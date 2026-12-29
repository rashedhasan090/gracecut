import io
import json
import os
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout

from gracecut.cli import main
from gracecut.core import (analyze_script, classify_argv, parse_dockerfile, parse_duration, scan, sleep_seconds)

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLES = os.path.join(os.path.dirname(HERE), "examples")


def deploy(container: str, grace: str = "", extra_spec: str = "", kind: str = "Deployment") -> str:
    body = textwrap.indent(textwrap.dedent(container).strip(), " " * 8)
    g = f"      terminationGracePeriodSeconds: {grace}\n" if grace else ""
    return (f"apiVersion: apps/v1\nkind: {kind}\nmetadata:\n  name: app\nspec:\n  template:\n    spec:\n"
            f"{g}{extra_spec}      containers:\n{body}\n")


class Tmp(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def write(self, name: str, text: str) -> str:
        p = os.path.join(self.dir.name, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
        return p

    def rules(self, *names, **kw):
        findings, budgets = scan([self.dir.name], **kw)
        self.budgets = budgets
        return sorted(f.rule for f in findings)


class Durations(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(parse_duration("30"), 30)
        self.assertEqual(parse_duration("1m30s"), 90)
        self.assertEqual(parse_duration("500ms"), 0.5)
        self.assertEqual(parse_duration("2500", millis=True), 2.5)
        self.assertIsNone(parse_duration("{{ .Values.grace }}"))
        self.assertIsNone(parse_duration("soon"))

    def test_sleep_sum(self):
        self.assertEqual(sleep_seconds("sleep 5 && nginx -s quit; sleep 2"), 7)
        self.assertEqual(sleep_seconds("sleep 1m"), 60)
        self.assertEqual(sleep_seconds("nosleep 9"), 0)


class Pid1(unittest.TestCase):
    def test_compound_script_is_shell(self):
        self.assertEqual(analyze_script("./migrate && ./serve"), "shell")
        self.assertEqual(analyze_script("cat cfg | ./serve"), "shell")

    def test_exec_last_and_single(self):
        self.assertEqual(analyze_script("./migrate && exec ./serve"), "exec")
        self.assertEqual(analyze_script("./serve --port 80"), "single")
        self.assertEqual(analyze_script("trap 'kill $PID' TERM; ./serve & PID=$!; wait"), "trap")

    def test_classify(self):
        self.assertEqual(classify_argv(["tini", "--", "sh", "-c", "a; b"])[0], "init")
        self.assertEqual(classify_argv(["/bin/bash", "-ec", "a; b"])[0], "shell")
        self.assertEqual(classify_argv(["env", "FOO=1", "sh", "-c", "a && b"])[0], "direct")
        self.assertEqual(classify_argv(["/app/server"])[0], "direct")
        self.assertEqual(classify_argv(None)[0], "unknown")


class DockerfileParsing(unittest.TestCase):
    def test_final_stage_and_forms(self):
        df = parse_dockerfile("FROM golang AS b\nRUN x\nFROM scratch\nENV STOP_TIMEOUT=20s A=1\n"
                              "STOPSIGNAL SIGINT\nENTRYPOINT [\"/app\"]\nCMD [\"--x\"]\n", "Dockerfile")
        self.assertTrue(df.static_base)
        self.assertEqual(df.argv(), ["/app", "--x"])
        self.assertEqual(df.argv(["--y"]), ["/app", "--y"])
        self.assertEqual(df.env["STOP_TIMEOUT"], "20s")
        self.assertEqual(df.stopsignal, "SIGINT")

    def test_shell_entrypoint_ignores_cmd(self):
        df = parse_dockerfile("FROM alpine\nENTRYPOINT ./a && ./b\nCMD [\"x\"]\n", "Dockerfile")
        self.assertEqual(df.argv(), ["/bin/sh", "-c", "./a && ./b"])

    def test_stage_inheritance(self):
        df = parse_dockerfile("FROM alpine AS base\nCMD [\"/srv\"]\nFROM base\n", "Dockerfile")
        self.assertEqual(df.argv(), ["/srv"])


class Kubernetes(Tmp):
    def test_drain_over_budget(self):
        self.write("d.yaml", deploy("""
        - name: api
          image: acme/api
          env:
            - name: SHUTDOWN_TIMEOUT
              value: 30s
          lifecycle:
            preStop:
              sleep:
                seconds: 10
        """, grace="30"))
        self.assertEqual(self.rules(), ["drain-over-budget"])

    def test_default_grace_used(self):
        self.write("d.yaml", deploy("""
        - name: api
          image: acme/api
          args: ["--graceful-timeout", "40"]
        """))
        self.assertEqual(self.rules(), ["drain-over-budget"])
        self.assertEqual(self.budgets[0].grace, 30)

    def test_fits(self):
        self.write("d.yaml", deploy("""
        - name: api
          image: acme/api
          ports: [{containerPort: 80}]
          env:
            - name: SHUTDOWN_TIMEOUT
              value: "20"
          lifecycle:
            preStop:
              sleep: {seconds: 5}
        """, grace="40"))
        self.assertEqual(self.rules(), [])

    def test_prestop_eats_grace(self):
        self.write("d.yaml", deploy("""
        - name: api
          image: acme/api
          lifecycle:
            preStop:
              exec:
                command: ["/bin/sh", "-c", "sleep 20 && nginx -s quit; sleep 15"]
        """, grace="30"))
        self.assertEqual(self.rules(), ["prestop-eats-grace"])
        self.assertEqual(self.budgets[0].prestop, 35)

    def test_zero_grace(self):
        self.write("d.yaml", deploy("- name: a\n  image: x", grace="0"))
        self.assertEqual(self.rules(), ["zero-grace"])

    def test_no_and_short_drain_delay(self):
        self.write("a.yaml", deploy("- name: a\n  image: x\n  ports: [{containerPort: 80}]"))
        self.write("b.yaml", deploy("- name: b\n  image: x\n  ports: [{containerPort: 80}]\n"
                                    "  lifecycle: {preStop: {sleep: {seconds: 2}}}"))
        self.assertEqual(self.rules(), ["no-drain-delay", "short-drain-delay"])

    def test_propagation_flag(self):
        self.write("b.yaml", deploy("- name: b\n  image: x\n  ports: [{containerPort: 80}]\n"
                                    "  lifecycle: {preStop: {sleep: {seconds: 2}}}"))
        self.assertEqual(self.rules(propagation=1), [])

    def test_jobs_do_not_need_drain_delay(self):
        self.write("j.yaml", deploy("- name: j\n  image: x\n  ports: [{containerPort: 80}]", kind="Job"))
        self.assertEqual(self.rules(), [])

    def test_pid1_shell_from_command(self):
        self.write("d.yaml", deploy("- name: a\n  image: x\n  command: [sh, -c, './migrate && ./serve']"))
        self.assertEqual(self.rules(), ["pid1-shell"])

    def test_pid1_exec_is_fine(self):
        self.write("d.yaml", deploy("- name: a\n  image: x\n  command: [sh, -c, './migrate && exec ./serve']"))
        self.assertEqual(self.rules(), [])

    def test_shared_pid_namespace_message(self):
        self.write("d.yaml", deploy("- name: a\n  image: x\n  command: [sh, -c, 'a; b']",
                                    extra_spec="      shareProcessNamespace: true\n"))
        findings, _ = scan([self.dir.name])
        self.assertIn("shareProcessNamespace", findings[0].message)

    def test_pid1_shell_from_matched_dockerfile(self):
        self.write("gateway/Dockerfile", "FROM node:22\nCMD node migrate.js && node server.js\n")
        self.write("d.yaml", deploy("- name: g\n  image: ghcr.io/acme/gateway:1.2"))
        findings, _ = scan([self.dir.name])
        self.assertEqual([(f.rule, f.where.startswith("Deployment")) for f in findings], [("pid1-shell", True)])

    def test_args_override_dockerfile_cmd(self):
        self.write("gateway/Dockerfile", "FROM node:22\nCMD node migrate.js && node server.js\n")
        self.write("d.yaml", deploy("- name: g\n  image: gateway\n  args: [node, server.js]"))
        self.assertEqual(self.rules(), [])

    def test_exec_prestop_on_distroless(self):
        self.write("api/Dockerfile", "FROM golang AS b\nFROM gcr.io/distroless/static\nENTRYPOINT [\"/api\"]\n")
        self.write("d.yaml", deploy("- name: a\n  image: acme/api:1\n"
                                    "  lifecycle: {preStop: {exec: {command: [sleep, '10']}}}"))
        self.assertEqual(self.rules(), ["prestop-no-binary"])

    def test_native_sleep_on_distroless_ok(self):
        self.write("d.yaml", deploy("- name: a\n  image: gcr.io/distroless/base\n"
                                    "  lifecycle: {preStop: {sleep: {seconds: 10}}}"))
        self.assertEqual(self.rules(), [])

    def test_dockerfile_env_drain_and_stopsignal(self):
        self.write("svc/Dockerfile", "FROM alpine\nENV DRAIN_TIMEOUT=50\nSTOPSIGNAL SIGKILL\nCMD [\"/svc\"]\n")
        self.write("d.yaml", deploy("- name: a\n  image: svc"))
        self.assertEqual(self.rules(), ["drain-over-budget", "stopsignal-kill"])

    def test_annotation_override(self):
        text = deploy("- name: a\n  image: x\n  env: [{name: SHUTDOWN_TIMEOUT, value: '90'}]", grace="60")
        text = text.replace("  template:\n", "  template:\n    metadata:\n      annotations:\n"
                                             "        gracecut.io/drain.a: 20s\n")
        self.write("d.yaml", text)
        self.assertEqual(self.rules(), [])

    def test_json_manifest(self):
        self.write("p.json", json.dumps({"kind": "Pod", "metadata": {"name": "p"}, "spec": {
            "terminationGracePeriodSeconds": 5,
            "containers": [{"name": "c", "image": "x", "env": [{"name": "SHUTDOWN_TIMEOUT_MS", "value": "9000"}]}]}}))
        self.assertEqual(self.rules(), ["drain-over-budget"])


class Compose(Tmp):
    def test_default_ten_seconds(self):
        self.write("compose.yaml", "services:\n  w:\n    image: w\n    environment:\n"
                                   "      - GRACEFUL_SHUTDOWN_SECONDS=30\n")
        self.assertEqual(self.rules(), ["drain-over-budget"])

    def test_init_true_saves_shell(self):
        self.write("compose.yaml", "services:\n  w:\n    image: w\n    init: true\n"
                                   "    entrypoint: [sh, -c, 'a && b']\n")
        self.assertEqual(self.rules(), [])
        self.write("compose.yaml", "services:\n  w:\n    image: w\n    entrypoint: [sh, -c, 'a && b']\n")
        self.assertEqual(self.rules(), ["pid1-shell"])

    def test_string_command_is_not_a_shell(self):
        self.write("compose.yaml", "services:\n  w:\n    image: w\n    command: ./a && ./b\n")
        self.assertEqual(self.rules(), [])

    def test_stop_grace_period_and_signal(self):
        self.write("compose.yaml", "services:\n  w:\n    image: w\n    stop_grace_period: 1m30s\n"
                                   "    stop_signal: SIGKILL\n    environment: {DRAIN_TIMEOUT: 60s}\n")
        self.assertEqual(self.rules(), ["stopsignal-kill"])


class Standalone(Tmp):
    def test_unreferenced_dockerfile(self):
        self.write("x/Dockerfile", "FROM alpine\nCMD ./a; ./b\n")
        findings, _ = scan([self.dir.name])
        self.assertEqual([(f.rule, f.severity) for f in findings], [("pid1-shell", "warn")])

    def test_parse_error_reported(self):
        self.write("bad.json", "{nope")
        self.assertEqual(self.rules(), ["parse-error"])


class CliAndExamples(unittest.TestCase):
    def run_cli(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(list(argv))
        return code, buf.getvalue()

    def test_examples_text(self):
        code, out = self.run_cli(EXAMPLES)
        self.assertEqual(code, 1)
        for rule in ("drain-over-budget", "stopsignal-kill", "prestop-no-binary", "pid1-shell", "prestop-eats-grace"):
            self.assertIn(rule, out)
        self.assertNotIn("Deployment/web", out)

    def test_examples_json(self):
        code, out = self.run_cli(EXAMPLES, "--format", "json", "--fail-on", "never")
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(len(data["budgets"]), 6)
        api = [b for b in data["budgets"] if b["where"].startswith("Deployment/api")][0]
        self.assertEqual(api["prestop"], 0.0)

    def test_bad_dockerfile_flag(self):
        code, _ = self.run_cli(EXAMPLES, "--dockerfile", "nonsense")
        self.assertEqual(code, 2)

    def test_explicit_dockerfile_mapping(self):
        code, out = self.run_cli(os.path.join(EXAMPLES, "k8s"), "--dockerfile",
                                 "gateway=" + os.path.join(EXAMPLES, "app", "gateway", "Dockerfile"))
        self.assertIn("Deployment/gateway container gateway: PID 1", out)


if __name__ == "__main__":
    unittest.main()

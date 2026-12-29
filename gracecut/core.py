"""Compose the shutdown time budget of each container and find where it breaks.

When Kubernetes (or Docker Compose) stops a container, three clocks run at once:
the grace period, the preStop hook, and the app's own drain timeout. And one
fact decides whether the app hears SIGTERM at all: what runs as PID 1.
gracecut reads manifests, Compose files and Dockerfiles together and reports
budgets that cannot add up.
"""
from __future__ import annotations

import json
import os
import re
import shlex
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .yamlite import Node, YamlError, load_documents

SEVERITY = {"info": 0, "warn": 1, "error": 2}
DEFAULT_K8S_GRACE = 30.0
DEFAULT_COMPOSE_GRACE = 10.0
KILL_EXTENSION = 2.0  # kubelet gives a still-running preStop hook one 2s extension
SHELLS = {"sh", "bash", "ash", "dash", "zsh", "ksh", "busybox"}
INITS = {"tini", "tini-static", "dumb-init", "catatonit", "s6-svscan", "init", "runsvdir", "supervisord", "docker-init"}
JOB_KINDS = {"Job", "CronJob"}
TEMPLATE = ("{{", "\x24{")


@dataclass
class Finding:
    path: str
    line: int
    severity: str
    rule: str
    where: str
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Budget:
    path: str
    line: int
    where: str
    grace: Optional[float]
    prestop: Optional[float]
    drain: Optional[float]
    drain_source: str
    pid1: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------- durations

_DUR = re.compile(r"(\d+(?:\.\d+)?)(ms|h|m|s)")


def parse_duration(raw: Any, millis: bool = False) -> Optional[float]:
    """Parse 30, "30s", "1m30s", "500ms" (Go/Compose style) into seconds."""
    if raw is None:
        return None
    s = str(raw).strip().strip("'\"").lower()
    if not s or any(t in s for t in TEMPLATE):
        return None
    if re.fullmatch(r"\d+(?:\.\d+)?", s):
        v = float(s)
        return v / 1000.0 if millis else v
    pos, total = 0, 0.0
    for m in _DUR.finditer(s):
        if m.start() != pos:
            return None
        total += float(m.group(1)) * {"ms": 0.001, "s": 1, "m": 60, "h": 3600}[m.group(2)]
        pos = m.end()
    return total if pos == len(s) and pos > 0 else None


def fmt_s(v: Optional[float]) -> str:
    return "?" if v is None else f"{v:g}s"


_SLEEP = re.compile(r"(?:^|[;&|\s(])sleep\s+(\d+(?:\.\d+)?)([smh]?)(?=$|[\s;&|)])")


def sleep_seconds(text: str) -> float:
    total = 0.0
    for m in _SLEEP.finditer(text):
        total += float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600}[m.group(2)]
    return total


# ---------------------------------------------------------------- PID 1

def _base(cmd: str) -> str:
    return os.path.basename(cmd.strip())


def analyze_script(script: str) -> str:
    """Classify a 'sh -c' script by whether the app ends up receiving SIGTERM."""
    s = script.strip()
    if re.search(r"\btrap\b[^\n]*\b(TERM|SIGTERM|15)\b", s):
        return "trap"
    segs = [x.strip() for x in re.split(r"\n|;|&&|\|\||(?<![>&])&(?![&>])|(?<!\|)\|(?!\|)", s) if x.strip()]
    compound = len(segs) > 1 or bool(re.search(r"(?<![>&])&\s*$", s))
    last = segs[-1] if segs else ""
    if last == "exec" or last.startswith("exec "):
        return "exec"
    words = last.split()
    if words and _base(words[0]) in INITS:
        return "init"
    return "shell" if compound else "single"  # bash/dash exec a lone simple command in place


def classify_argv(argv: Optional[List[str]]) -> Tuple[str, str]:
    """Return (kind, detail); kind is unknown, direct, init, script, ok-shell or shell."""
    if not argv:
        return "unknown", ""
    head = _base(argv[0])
    if head in INITS:
        return "init", head
    if head == "env" and len(argv) > 1:
        return classify_argv(argv[1:])
    if head in SHELLS:
        rest = argv[1:]
        if head == "busybox" and rest and rest[0] in SHELLS:
            rest = rest[1:]
        for i, a in enumerate(rest):
            if a.startswith("-") and "c" in a[1:] and i + 1 < len(rest):
                kind = analyze_script(rest[i + 1])
                return ("shell", rest[i + 1]) if kind == "shell" else ("ok-shell", kind)
        if rest and not rest[0].startswith("-"):
            return "script", rest[0]
    return "direct", head


# ---------------------------------------------------------------- Dockerfiles

@dataclass
class Dockerfile:
    path: str
    base: str = ""
    entrypoint: Any = None  # ("exec", [..]) or ("shell", "..")
    cmd: Any = None
    stopsignal: Optional[str] = None
    stopsignal_line: int = 0
    env: Dict[str, str] = field(default_factory=dict)
    line: int = 1

    def argv(self, override_args: Optional[List[str]] = None) -> Optional[List[str]]:
        def as_argv(form):
            if form is None:
                return None
            kind, val = form
            return list(val) if kind == "exec" else ["/bin/sh", "-c", val]
        ep = self.entrypoint
        if ep is not None and ep[0] == "shell":
            return as_argv(ep)  # shell-form ENTRYPOINT ignores CMD and args
        cmd = list(override_args) if override_args is not None else as_argv(self.cmd)
        if ep is not None:
            return list(ep[1]) + (cmd or [])
        return cmd

    @property
    def static_base(self) -> bool:
        return is_static_image(self.base)


def is_static_image(image: str) -> bool:
    b = (image or "").lower()
    return b == "scratch" or "distroless" in b or "chainguard/static" in b


def parse_dockerfile(text: str, path: str) -> Dockerfile:
    logical: List[Tuple[int, str]] = []
    buf, start = "", 0
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if not buf:
            start = no
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        logical.append((start, buf.strip()))
        buf = ""
    if buf:
        logical.append((start, buf.strip()))
    stages: Dict[str, Dockerfile] = {}
    cur = Dockerfile(path)
    for no, ins in logical:
        parts = ins.split(None, 1)
        op, arg = parts[0].upper(), (parts[1] if len(parts) > 1 else "")
        if op == "FROM":
            toks = [t for t in arg.split() if not t.startswith("--")]
            image = toks[0] if toks else ""
            alias = toks[2] if len(toks) >= 3 and toks[1].lower() == "as" else None
            if image in stages:
                p = stages[image]
                cur = Dockerfile(path, p.base, p.entrypoint, p.cmd, p.stopsignal, p.stopsignal_line, dict(p.env), no)
            else:
                cur = Dockerfile(path, image, line=no)
            if alias:
                stages[alias] = cur
        elif op in ("ENTRYPOINT", "CMD"):
            try:
                parsed = json.loads(arg)
                val = ("exec", [str(x) for x in parsed]) if isinstance(parsed, list) else ("shell", arg)
            except ValueError:
                val = ("shell", arg)
            if op == "ENTRYPOINT":
                cur.entrypoint = val
                cur.cmd = None  # setting ENTRYPOINT resets an inherited CMD
            else:
                cur.cmd = val
        elif op == "STOPSIGNAL":
            cur.stopsignal, cur.stopsignal_line = arg.strip(), no
        elif op == "ENV" and arg:
            if "=" in arg.split()[0]:
                for m in re.finditer(r"""(\w+)=("(?:[^"\\]|\\.)*"|'[^']*'|\S*)""", arg):
                    cur.env[m.group(1)] = m.group(2).strip("'\"")
            else:
                k, _, v = arg.partition(" ")
                cur.env[k.strip()] = v.strip().strip("'\"")
    return cur


def dockerfile_key(path: str) -> str:
    name = os.path.basename(path)
    low = name.lower()
    for pre in ("dockerfile.", "containerfile."):
        if low.startswith(pre):
            return name[len(pre):]
    for suf in (".dockerfile", ".containerfile"):
        if low.endswith(suf):
            return name[: -len(suf)]
    return os.path.basename(os.path.dirname(os.path.abspath(path)))


def image_key(image: str) -> str:
    last = image.split("@")[0].rsplit("/", 1)[-1]
    return last.split(":")[0]


# ---------------------------------------------------------------- drain detection

_ENV_DRAIN = re.compile(r"(SHUTDOWN|GRACEFUL|GRACE|DRAIN|TERMINATION|STOP)\w*(TIMEOUT|PERIOD|SECONDS|DELAY|WAIT)|TIMEOUT_PER_SHUTDOWN_PHASE", re.I)
_FLAG_DRAIN = re.compile(r"--(graceful-timeout|timeout-graceful-shutdown|shutdown-timeout|shutdown-grace-period|graceful-shutdown-timeout|drain-timeout|grace-period|shutdown-delay)(?:=|\s+)(\S+)")


def drain_from(env: Dict[str, str], argv: Optional[List[str]], annotations: Dict[str, str],
               cname: str) -> Tuple[Optional[float], str]:
    """Longest drain the app is configured to take, and where that came from."""
    for key in (f"gracecut.io/drain.{cname}", "gracecut.io/drain"):
        if key in annotations:
            return parse_duration(annotations[key]), f"annotation {key}"
    best: Tuple[Optional[float], str] = (None, "")
    cands: List[Tuple[Optional[float], str]] = []
    for k, v in env.items():
        if "PRESTOP" in k.upper() or not _ENV_DRAIN.search(k):
            continue
        cands.append((parse_duration(v, bool(re.search(r"(_MS|MILLIS|MILLISECONDS)$", k, re.I))), f"env {k}"))
    if argv:
        for m in _FLAG_DRAIN.finditer(" ".join(argv)):
            cands.append((parse_duration(m.group(2)), f"flag --{m.group(1)}"))
    for v, src in cands:
        if v is not None and (best[0] is None or v > best[0]):
            best = (v, src)
    return best


# ---------------------------------------------------------------- checker

def _s(n: Optional[Node]) -> Optional[str]:
    if n is None or n.value is None or isinstance(n.value, (dict, list)):
        return None
    return str(n.value)


def _list(n: Optional[Node]) -> Optional[List[str]]:
    if n is None or not isinstance(n.value, list):
        return None
    return ["" if isinstance(x.value, (dict, list)) else str(x.value) for x in n.value]


def _dict(n: Optional[Node]) -> Dict[str, Node]:
    return n.value if n is not None and isinstance(n.value, dict) else {}


def _is_kill(sig: Optional[str]) -> bool:
    return bool(sig) and sig.strip().upper().replace("SIG", "") in ("KILL", "9")  # type: ignore


class Checker:
    def __init__(self, dockerfiles: Dict[str, Dockerfile], propagation: float = 5.0):
        self.dockerfiles = dockerfiles
        self.propagation = propagation
        self.findings: List[Finding] = []
        self.budgets: List[Budget] = []
        self.used: set = set()

    def add(self, path, line, sev, rule, where, msg):
        self.findings.append(Finding(path, line, sev, rule, where, msg))

    def match_dockerfile(self, image: Optional[str]) -> Optional[Dockerfile]:
        if not image:
            return None
        return self.dockerfiles.get(image) or self.dockerfiles.get(image_key(image))

    # ------------------------------------------------ shared budget logic
    def evaluate(self, path: str, line: int, where: str, *, grace: Optional[float], grace_src: str,
                 prestop: Optional[float], prestop_kind: str, argv: Optional[List[str]], env: Dict[str, str],
                 annotations: Dict[str, str], cname: str, df: Optional[Dockerfile], serves: bool,
                 shared_pid: bool, stop_signal: Optional[str], stop_line: int, init: bool, image: str,
                 platform: str, extra_args: Optional[List[str]] = None):
        if df is not None:
            self.used.add(df.path)
        pid_kind = "init" if init else classify_argv(argv)[0]
        drain, drain_src = drain_from(env, (argv or []) + (extra_args or []), annotations, cname)
        if _is_kill(stop_signal):
            self.add(path, stop_line or line, "error", "stopsignal-kill", where,
                     f"stop signal is {stop_signal}: the app is killed outright and never gets to drain")
        static_base = df.base if df is not None and df.static_base else (image if is_static_image(image) else "")
        if prestop_kind == "exec" and static_base:
            self.add(path, line, "error", "prestop-no-binary", where,
                     f"exec preStop needs a shell or sleep binary but {static_base!r} has neither; the hook fails "
                     f"and the {fmt_s(prestop)} delay never happens (use lifecycle.preStop.sleep.seconds)")
            prestop = 0.0
        self.budgets.append(Budget(path, line, where, grace, prestop, drain, drain_src, pid_kind))
        if grace is not None and grace <= 0:
            self.add(path, line, "error", "zero-grace", where,
                     f"{grace_src} is {fmt_s(grace)}: the container is SIGKILLed with no time to drain")
            return
        if pid_kind == "shell":
            if shared_pid:
                msg = ("runs under a compound 'sh -c' script; with shareProcessNamespace the shell dies on SIGTERM "
                       "without forwarding it, the container exits, and the app child is killed with no drain")
            else:
                msg = (f"PID 1 is a shell running a compound script; PID 1 ignores SIGTERM without a handler and sh "
                       f"does not forward it, so every stop waits the full {fmt_s(grace)} and ends in SIGKILL "
                       f"(exec the last command, or run an init such as tini)")
            self.add(path, line, "error", "pid1-shell", where, msg)
        pre = prestop or 0.0
        if grace is not None and pre >= grace:
            ext = KILL_EXTENSION if platform == "k8s" else 0.0
            self.add(path, line, "error", "prestop-eats-grace", where,
                     f"preStop takes {fmt_s(pre)} but {grace_src} is {fmt_s(grace)}: SIGTERM arrives at most "
                     f"{fmt_s(ext)} before SIGKILL")
        elif grace is not None and drain is not None and pre + drain > grace:
            self.add(path, line, "error", "drain-over-budget", where,
                     f"preStop {fmt_s(pre)} + app drain {fmt_s(drain)} ({drain_src}) = {fmt_s(pre + drain)} exceeds "
                     f"{grace_src} {fmt_s(grace)}; in-flight work is SIGKILLed {fmt_s(pre + drain - grace)} early "
                     f"(raise the grace to at least {fmt_s(pre + drain + 5)})")
        if serves and platform == "k8s":
            if prestop_kind == "none":
                self.add(path, line, "warn", "no-drain-delay", where,
                         f"serves ports but has no preStop delay: SIGTERM races endpoint removal, so new connections "
                         f"can land after the app stops accepting (sleep at least {fmt_s(self.propagation)})")
            elif prestop_kind != "http" and pre < self.propagation:
                self.add(path, line, "warn", "short-drain-delay", where,
                         f"preStop delay {fmt_s(pre)} is shorter than the {fmt_s(self.propagation)} endpoint "
                         f"propagation estimate")

    # ------------------------------------------------ Kubernetes
    def walk_k8s(self, path: str, node: Node, kind: str, name: str, ann: Dict[str, str]):
        v = node.value
        if isinstance(v, dict):
            here = dict(ann)
            for k, a in _dict(_dict(v.get("metadata")).get("annotations")).items():
                if _s(a) is not None:
                    here[k] = _s(a)  # type: ignore
            cn = v.get("containers")
            if cn is not None and isinstance(cn.value, list):
                self.pod_spec(path, node, kind, name, here)
                return
            for child in v.values():
                self.walk_k8s(path, child, kind, name, here)
        elif isinstance(v, list):
            for item in v:
                self.walk_k8s(path, item, kind, name, ann)

    def pod_spec(self, path: str, spec: Node, kind: str, name: str, ann: Dict[str, str]):
        sv = spec.value
        g_node = sv.get("terminationGracePeriodSeconds")
        grace = parse_duration(_s(g_node)) if g_node is not None else DEFAULT_K8S_GRACE
        grace_src = "terminationGracePeriodSeconds" if g_node is not None else "default terminationGracePeriodSeconds"
        shared = (_s(sv.get("shareProcessNamespace")) or "").lower() == "true"
        for c in sv["containers"].value:
            cv = _dict(c)
            cname = _s(cv.get("name")) or "?"
            image = _s(cv.get("image")) or ""
            where = f"{kind or 'Pod'}/{name or '?'} container {cname}"
            lc = _dict(cv.get("lifecycle"))
            pre = _dict(lc.get("preStop"))
            prestop: Optional[float] = None
            pkind = "none"
            if "sleep" in pre:
                prestop, pkind = parse_duration(_s(_dict(pre["sleep"]).get("seconds"))) or 0.0, "sleep"
            elif "exec" in pre:
                prestop, pkind = sleep_seconds(" ".join(_list(_dict(pre["exec"]).get("command")) or [])), "exec"
            elif "httpGet" in pre:
                prestop, pkind = 0.0, "http"
            df = self.match_dockerfile(image)
            env: Dict[str, str] = dict(df.env) if df is not None else {}
            env_node = cv.get("env")
            for e in (env_node.value if env_node is not None and isinstance(env_node.value, list) else []):
                ev = _dict(e)
                k, val = _s(ev.get("name")), _s(ev.get("value"))
                if k and val is not None:
                    env[k] = val
            command, args = _list(cv.get("command")), _list(cv.get("args"))
            if command is not None:
                argv: Optional[List[str]] = command + (args or [])
            elif df is not None:
                argv = df.argv(args)
            else:
                argv = None
            stop = _s(lc.get("stopSignal"))
            stop_line = lc["stopSignal"].line if stop else 0
            if not stop and df is not None and df.stopsignal:
                stop = df.stopsignal
            ports = cv.get("ports")
            serves = ports is not None and isinstance(ports.value, list) and len(ports.value) > 0 \
                and kind not in JOB_KINDS
            self.evaluate(path, c.line, where, grace=grace, grace_src=grace_src, prestop=prestop, prestop_kind=pkind,
                          argv=argv, env=env, annotations=ann, cname=cname, df=df, serves=serves,
                          shared_pid=shared, stop_signal=stop, stop_line=stop_line, init=False, image=image,
                          platform="k8s", extra_args=args if argv is None else None)

    # ------------------------------------------------ Compose
    def compose(self, path: str, doc: Node):
        for sname, svc in _dict(doc.value.get("services")).items():
            sv = _dict(svc)
            g = sv.get("stop_grace_period")
            grace = parse_duration(_s(g)) if g is not None else DEFAULT_COMPOSE_GRACE
            grace_src = "stop_grace_period" if g is not None else "default stop_grace_period (10s)"
            image = _s(sv.get("image")) or ""
            df = None
            build = sv.get("build")
            if build is not None:
                ctx = _s(build) or _s(_dict(build).get("context")) or ""
                dfile = _s(_dict(build).get("dockerfile"))
                keys = [dockerfile_key(dfile) if dfile else None,
                        os.path.basename(os.path.normpath(ctx)) if ctx else None, sname]
                for key in keys:
                    if key and key in self.dockerfiles:
                        df = self.dockerfiles[key]
                        break
            if df is None:
                df = self.match_dockerfile(image) or self.dockerfiles.get(sname)
            env: Dict[str, str] = dict(df.env) if df else {}
            e = sv.get("environment")
            if e is not None and isinstance(e.value, dict):
                env.update({k: _s(x) or "" for k, x in e.value.items()})
            else:
                for item in _list(e) or []:
                    k, _, val = item.partition("=")
                    env[k] = val
            ep, cmd = _argvish(sv.get("entrypoint")), _argvish(sv.get("command"))
            if ep is not None:
                argv = ep + (cmd or [])
            elif df is not None:
                argv = df.argv(cmd)
            else:
                argv = cmd
            stop = _s(sv.get("stop_signal"))
            stop_line = sv["stop_signal"].line if stop else 0
            if not stop and df is not None and df.stopsignal:
                stop = df.stopsignal
            init = (_s(sv.get("init")) or "").lower() == "true"
            self.evaluate(path, svc.line, f"service {sname}", grace=grace, grace_src=grace_src, prestop=None,
                          prestop_kind="none", argv=argv, env=env, annotations={}, cname=sname, df=df, serves=False,
                          shared_pid=False, stop_signal=stop, stop_line=stop_line, init=init, image=image,
                          platform="compose")

    # ------------------------------------------------ Dockerfiles nobody referenced
    def dockerfile_alone(self, df: Dockerfile):
        where = f"Dockerfile {dockerfile_key(df.path)}"
        if classify_argv(df.argv())[0] == "shell":
            self.add(df.path, df.line, "warn", "pid1-shell", where,
                     "default command is a compound 'sh -c' script: PID 1 ignores SIGTERM, so stops end in SIGKILL "
                     "after the grace period unless the runtime overrides the command")
        if _is_kill(df.stopsignal):
            self.add(df.path, df.stopsignal_line, "error", "stopsignal-kill", where,
                     f"STOPSIGNAL {df.stopsignal} means the app is killed outright and never drains")


def _argvish(n: Optional[Node]) -> Optional[List[str]]:
    """Compose command/entrypoint: a list, or a string Compose splits shell-style (no shell runs)."""
    if n is None:
        return None
    lst = _list(n)
    if lst is not None:
        return lst
    text = _s(n) or ""
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _json_to_node(obj: Any) -> Node:
    if isinstance(obj, dict):
        return Node({k: _json_to_node(v) for k, v in obj.items()}, 1)
    if isinstance(obj, list):
        return Node([_json_to_node(v) for v in obj], 1)
    if isinstance(obj, bool) or obj is None:
        return Node(None if obj is None else str(obj).lower(), 1)
    return Node(str(obj), 1)


def load_text(text: str, path: str) -> List[Node]:
    if path.endswith(".json") or text.lstrip().startswith(("{", "[")):
        data = json.loads(text)
        return [_json_to_node(d) for d in (data if isinstance(data, list) else [data])]
    return load_documents(text)


def is_dockerfile(path: str) -> bool:
    low = os.path.basename(path).lower()
    return low in ("dockerfile", "containerfile") or low.startswith(("dockerfile.", "containerfile.")) \
        or low.endswith((".dockerfile", ".containerfile"))


def iter_files(paths: Iterable[str]) -> List[str]:
    out: List[str] = []
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in (".git", "node_modules", ".venv", "__pycache__"))
                for f in sorted(files):
                    fp = os.path.join(root, f)
                    if f.endswith((".yaml", ".yml", ".json")) or is_dockerfile(fp):
                        out.append(fp)
        else:
            out.append(p)
    return out


def scan(paths: Iterable[str], dockerfile_map: Optional[Dict[str, str]] = None,
         propagation: float = 5.0) -> Tuple[List[Finding], List[Budget]]:
    files = iter_files(paths)
    dfs: Dict[str, Dockerfile] = {}
    for key, p in (dockerfile_map or {}).items():
        with open(p, encoding="utf-8") as fh:
            dfs[key] = parse_dockerfile(fh.read(), p)
    for f in files:
        if is_dockerfile(f):
            with open(f, encoding="utf-8") as fh:
                dfs.setdefault(dockerfile_key(f), parse_dockerfile(fh.read(), f))
    ck = Checker(dfs, propagation)
    for f in files:
        if is_dockerfile(f):
            continue
        try:
            with open(f, encoding="utf-8") as fh:
                docs = load_text(fh.read(), f)
        except (ValueError, YamlError, UnicodeDecodeError) as e:
            ck.add(f, 1, "error", "parse-error", "file", f"cannot parse: {e}")
            continue
        for d in docs:
            if not isinstance(d.value, dict):
                continue
            if "services" in d.value and "kind" not in d.value:
                ck.compose(f, d)
            else:
                meta = _dict(d.value.get("metadata"))
                ck.walk_k8s(f, d, _s(d.value.get("kind")) or "", _s(meta.get("name")) or "", {})
    seen = set()
    for df in dfs.values():
        if df.path not in ck.used and df.path not in seen:
            seen.add(df.path)
            ck.dockerfile_alone(df)
    ck.findings.sort(key=lambda x: (x.path, x.line, -SEVERITY[x.severity], x.rule))
    return ck.findings, ck.budgets

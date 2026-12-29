# gracecut

**Find container shutdown budgets that cannot add up.**

When Kubernetes or Docker Compose stops a container, several clocks run at once: the grace period, the preStop hook, and the app's own drain timeout. Whether the app hears SIGTERM at all depends on what runs as PID 1. Each setting usually lives in a different file (Deployment YAML, Dockerfile, an env var, a server flag), so no single linter sees the whole picture. A 30s drain timeout behind a 10s preStop sleep under the default 30s grace looks fine in every file on its own. Together they guarantee SIGKILL in the middle of in-flight requests.

gracecut reads manifests, Compose files and Dockerfiles together, builds a per-container shutdown timeline, and reports where it breaks. It's offline, uses only the Python standard library, and needs no cluster.

## What's new here

Existing linters look at one file at a time: hadolint for shell-form `CMD`, kube-linter or Polaris for missing probes. gracecut puts the pieces from different files together:

- **Budget composition.** It adds the preStop delay (native `sleep`, `exec` sleeps summed through `sh -c` scripts) to the app's drain timeout and compares the total with `terminationGracePeriodSeconds` or `stop_grace_period`, including the defaults people forget (30s for Kubernetes, 10s for Compose).
- **Drain discovery.** It finds the app's drain time in env vars (`SHUTDOWN_TIMEOUT`, `GRACEFUL_TIMEOUT`, `DRAIN_TIMEOUT_SECONDS`, Spring's `TIMEOUT_PER_SHUTDOWN_PHASE`, `*_MS` in milliseconds), in server flags (gunicorn `--graceful-timeout`, uvicorn `--timeout-graceful-shutdown`, `--shutdown-timeout`, and more), and in the matched Dockerfile's `ENV`. You can also set it directly with a `gracecut.io/drain` annotation.
- **Effective PID 1.** It resolves the real argv from Kubernetes `command`/`args`, Compose `entrypoint`/`command`, and the Dockerfile's `ENTRYPOINT`/`CMD` in shell or exec form, following multi-stage inheritance. It flags only compound `sh -c` scripts that never `exec` the app. A lone command is fine because bash and dash exec it in place. `trap`, `tini`, `dumb-init` and Compose `init: true` are recognized.
- **Hooks that cannot run.** An `exec` preStop that calls `sleep` in a distroless or scratch image fails, so the delay you planned never happens. gracecut catches this by reading the final stage of the matched Dockerfile.

## Rules

| rule | severity | meaning |
|---|---|---|
| `drain-over-budget` | error | preStop + app drain exceeds the grace period, so in-flight work gets SIGKILLed |
| `prestop-eats-grace` | error | the preStop delay uses up the grace period, and SIGTERM arrives at most 2s before SIGKILL |
| `pid1-shell` | error | a compound `sh -c` script is PID 1 and SIGTERM is never forwarded (warn for a Dockerfile no manifest uses) |
| `prestop-no-binary` | error | an exec preStop runs in an image with no shell or `sleep` |
| `zero-grace` | error | the grace period is 0 |
| `stopsignal-kill` | error | `STOPSIGNAL`, `stop_signal`, or `lifecycle.stopSignal` is SIGKILL |
| `no-drain-delay` | warn | a serving container has no preStop delay, so SIGTERM races endpoint removal |
| `short-drain-delay` | warn | the preStop delay is shorter than `--propagation` (default 5s) |

## Install

```bash
pip install git+https://github.com/rashedhasan090/gracecut
# or, from a clone, no install needed
python3 -m gracecut --help
```

Requires Python 3.9 or newer. There are no dependencies.

## Run

```bash
gracecut k8s/ docker/                       # scan directories (YAML, JSON, Dockerfiles)
gracecut deploy.yaml --dockerfile api=services/api/Dockerfile
gracecut . --budget                         # also print every container's timeline
gracecut . --format json --fail-on warn     # for CI
```

Dockerfiles are matched to images automatically. `dir/Dockerfile` and `Dockerfile.dir` match an image whose last path part is `dir` (`ghcr.io/acme/dir:1.2`), and Compose `build:` contexts match too. Use `--dockerfile IMAGE=PATH` to pair them explicitly.

Exit codes: 0 means clean, 1 means findings at or above `--fail-on` (default `error`), and 2 means a usage or IO error.

## Demo

`examples/` holds four Deployments, two Dockerfiles and a Compose file. The `web` Deployment does it right: it uses `exec`, a native sleep, and 10s + 25s fits within 45s.

```
$ gracecut examples
examples/compose.yaml:3: error [drain-over-budget] service worker: preStop 0s + app drain 45s (env DRAIN_TIMEOUT_SECONDS) = 45s exceeds default stop_grace_period (10s) 10s; in-flight work is SIGKILLed 35s early (raise the grace to at least 50s)
examples/compose.yaml:10: error [stopsignal-kill] service queue: stop signal is SIGKILL: the app is killed outright and never gets to drain
examples/k8s/apps.yaml:10: error [prestop-no-binary] Deployment/api container api: exec preStop needs a shell or sleep binary but 'gcr.io/distroless/static-debian12' has neither; the hook fails and the 10s delay never happens (use lifecycle.preStop.sleep.seconds)
examples/k8s/apps.yaml:10: warn [short-drain-delay] Deployment/api container api: preStop delay 0s is shorter than the 5s endpoint propagation estimate
examples/k8s/apps.yaml:30: error [pid1-shell] Deployment/gateway container gateway: PID 1 is a shell running a compound script; PID 1 ignores SIGTERM without a handler and sh does not forward it, so every stop waits the full 30s and ends in SIGKILL (exec the last command, or run an init such as tini)
examples/k8s/apps.yaml:48: error [pid1-shell] StatefulSet/ledger container ledger: PID 1 is a shell running a compound script; PID 1 ignores SIGTERM without a handler and sh does not forward it, so every stop waits the full 20s and ends in SIGKILL (exec the last command, or run an init such as tini)
examples/k8s/apps.yaml:48: error [prestop-eats-grace] StatefulSet/ledger container ledger: preStop takes 25s but terminationGracePeriodSeconds is 20s: SIGTERM arrives at most 2s before SIGKILL
gracecut: 6 container(s), 6 error(s), 1 warning(s)
```

## Limits

- It reads the drain time from configuration only. A hard-coded timeout in the app's source is invisible, so add a `gracecut.io/drain` annotation for those.
- An app running directly as PID 1 that installs no SIGTERM handler (common with Node.js) also ignores SIGTERM. gracecut can't see handlers in code.
- Helm templates are skipped where values are templated. Render them first with `helm template`.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT

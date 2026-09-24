---
name: deploy-dev-rpm
description: Deploy a development RPM from a build container to a production host, including checksum, stack-flavor and plugin ABI verification, draining, installation or reinstallation, restarting the correct ATS service, and smoke testing. Use for production or production-like hosts that require SSH/YubiKey authentication.
---

# Deploy a Dev RPM

## Required inputs

Get all of these from the user before starting. Do not guess any of them. If
the RPM does not exist yet, use the build-dev-rpm skill first; it reports most
of these.

| Input | Notes |
| --- | --- |
| Build host | Where the build container runs. Assigned per person; never assume one. |
| Build container name | The container holding `~/edge-build/dist/`. |
| RPM file name(s) | From `~/edge-build/dist/` in the container. |
| Stack | `test` or `current`: the stack the RPM was built from. |
| Target host | The production host to deploy to. |

Also confirm that the target host is reachable over SSH from the build host.
These instructions run the production connections from the build host, because
that is where the RPM is and a workstation ControlMaster does not cover the
second hop. If the user reaches production some other way (for example a
separate jump host), adapt the copy step and ask before improvising.

## Safety

Treat the target as production. Only copy and inspect the RPM, take the host
out of rotation, drain it, install the RPM, restart ATS, and smoke test it.
**Never put the host back into rotation**; leave that to the user.

Stop and ask for direction whenever the correct package, ATS unit, or stack
flavor is ambiguous, or any verification step below fails.

## Time expectations

Unlike the build, the deployment is fast. Copying, draining, upgrading, and
restarting takes **about two minutes** end to end. If it has been running much
longer, something is stuck; read the state on the host rather than continuing
to wait. The two known causes are the `ts_diags` hang and output buffering,
both described below.

## Never pipe a long remote deploy through `tail` or `head`

`tail` cannot emit anything until its input closes, so

```bash
ssh -tt "$PROD" ./deploy.sh | tail -70   # WRONG
```

hides every line of a working deploy behind whatever runs last, and one hung
step makes a successful deployment indistinguishable from one that never
started. Write output to a file on the host and read the file, or let it stream
unfiltered:

```bash
ssh -tt "${SSH_MUX[@]}" "$PROD" "./deploy.sh 2>&1 | tee ~/deploy.log"
```

If the output is already lost this way, do not restart the deploy. Inspect the
host directly: `rpm -q <pkg>`, `systemctl show -p MainPID --value "$ATS_UNIT"`,
and `traffic_ctl server status` show exactly how far it got.

## Reuse the production SSH connection

Connect to the build host with agent forwarding (`ssh -A <build_host>`) and keep
that one shell open for the whole deployment so the variables below remain
set. Check the effective production-host SSH configuration there:

```bash
ssh -G "$PROD" | grep -E '^(controlmaster|controlpersist|controlpath) '
```

`ControlMaster` and `ControlPersist` do nothing without a `ControlPath`. Create
an explicit, temporary socket and use the same options for every `ssh` and
`scp` during the deployment:

```bash
PROD=<target_host>
CONTAINER=<build_container>
RPM_NAME=<rpm_file_name>
CONTROL_DIR=/tmp/$USER-ssh-control
CONTROL_PATH=$CONTROL_DIR/%C
mkdir -p "$CONTROL_DIR"
chmod 700 "$CONTROL_DIR"

SSH_MUX=(
  -o ControlMaster=auto
  -o ControlPersist=1800
  -o ControlPath="$CONTROL_PATH"
)

if ! ssh -O check "${SSH_MUX[@]}" "$PROD" 2>/dev/null; then
  # Tell the user immediately before this command that a YubiKey touch is due.
  ssh -MNf "${SSH_MUX[@]}" "$PROD"
fi
ssh -O check "${SSH_MUX[@]}" "$PROD"
```

If `ssh` cannot reach the agent (`SSH_AUTH_SOCK` unset or stale), the
build-host session was not opened with agent forwarding; reconnect with
`ssh -A`. Let the master expire on its own after 30 minutes so follow-up
diagnostics can reuse it. Do not repeatedly open non-multiplexed sessions.

ControlMaster only reuses SSH authentication; it does not authenticate `sudo`.
Because sudo credentials may be scoped to a TTY, keep one remote TTY open for
the complete inspect, drain, install, restart, smoke-test, and possible rollback
sequence. Run `sudo -v` once near the beginning and tell the user when that
separate YubiKey touch is due. If the host's sudo policy requires
authentication for every command, multiplexing cannot remove those prompts.

## Copy and verify the RPM

```bash
CONTAINER_HOME=$(docker exec -u "$(id -u)" "$CONTAINER" bash -c 'echo $HOME')
TMP_DIR=$(mktemp -d /tmp/rpm_copy.XXXXXX)
docker cp "$CONTAINER:$CONTAINER_HOME/edge-build/dist/$RPM_NAME" "$TMP_DIR/"
scp "${SSH_MUX[@]}" "$TMP_DIR/$RPM_NAME" "$PROD:"
rm -rf "$TMP_DIR"
```

Compare checksums before doing anything disruptive, and stop if they differ:

```bash
docker exec -u "$(id -u)" "$CONTAINER" cksum "$CONTAINER_HOME/edge-build/dist/$RPM_NAME"
ssh "${SSH_MUX[@]}" "$PROD" "cksum \"\$HOME/$RPM_NAME\""
```

## Verify the stack flavor

RPMs built from the `test` and `current` stacks are not interchangeable. On the
target, query an installed core package that came from a repository:

```bash
rpm -qa | grep -E '^edge2\.0-trafficserver[0-9.]+-[0-9]'
yum info -y --disablerepo='*' --enablerepo='edge*' <installed_core_nevra> \
  | grep 'From repo'
```

Require `edge_rpms-test` for a test build and `edge_rpms-current` for a current
build. A previously deployed dev package may report `@commandline`; do not use
it to infer the host's stack flavor.

## Plugin ABI preflight (Traffic Server RPMs)

A Traffic Server dev RPM replaces only the trafficserver package. The edge
plugins (carp, edge_connection, cert_loader, and others) ship in their own RPMs
and are **not** rebuilt. If the dev branch changed a C++ signature in a header
they compile against, the mangled symbol changes, the plugin fails to load, and
ATS treats that as `FATAL`: `traffic_server` exits and systemd crash-loops it.
The break can be in `libtsutil` / `libtscore`, not just the `TS*` C API.

Run this on the target **before draining**. Restrict the old exports to files
the trafficserver package owns, since other RPMs drop libraries into the same
`lib/` directory. Union `bin/traffic_server` with `lib/*.so*`: the RPM ships
`tsutil` as a shared library, so checking only `traffic_server` misses it.

```bash
TS_PKG=$(rpm -qp --qf '%{NAME}' "$HOME/$RPM_NAME")
ROOT=$(rpm -ql "$TS_PKG" | grep -m1 -E '/bin/traffic_server$' | sed 's|/bin/traffic_server$||')

for f in "$ROOT"/bin/traffic_server "$ROOT"/lib/*.so*; do
  rpm -qf "$f" 2>/dev/null | grep -q "^$TS_PKG-" || continue
  nm -D --defined-only "$f" | awk 'NF>=3 {print $NF}'
done | sort -u > ~/old_ts_exports.txt

NEW_DIR=$(mktemp -d ~/new_ts.XXXXXX)
(cd "$NEW_DIR" && rpm2cpio "$HOME/$RPM_NAME" | cpio -idm --quiet)
for f in "$NEW_DIR$ROOT"/bin/traffic_server "$NEW_DIR$ROOT"/lib/*.so*; do
  test -f "$f" && nm -D --defined-only "$f" | awk 'NF>=3 {print $NF}'
done | sort -u > ~/new_ts_exports.txt

for p in $(find "$ROOT" /opt/edge -name '*.so' 2>/dev/null | sort -u); do
  rpm -qf "$p" 2>/dev/null | grep -q "^$TS_PKG-" && continue
  nm -D --undefined-only "$p" 2>/dev/null | awk '{print $NF}' | sort -u \
    | comm -12 - ~/old_ts_exports.txt | comm -23 - ~/new_ts_exports.txt \
    | sed "s|^|MISSING $p: |"
done
rm -rf "$NEW_DIR"
```

Pass condition: no `MISSING` lines (a net symbol gain is fine). Any `MISSING`
line names a plugin that will abort startup; stop and report it. Skip this
section for plugin-only RPMs.

## Install and restart

Open one multiplexed TTY and keep it open through smoke testing and rollback:

```bash
ssh -tt "${SSH_MUX[@]}" "$PROD"
```

In that remote TTY, record the installed package and its embedded source
revision before making changes. Discover the active ATS unit rather than
assuming a name; deployments use names such as `trafficserver10.0.service`:

```bash
RPM_PATH=$HOME/<rpm_name>
rpm -qa | grep -i '<component_pattern>'
rpm -qi <installed_package>

systemctl list-units --type=service --all --no-legend | grep -i trafficserver
ATS_UNIT=<the_single_active_unmasked_trafficserver_unit>
test "$(systemctl is-active "$ATS_UNIT")" = active
OLD_PID=$(systemctl show -p MainPID --value "$ATS_UNIT")
```

Authenticate sudo once, then take the host out of rotation and drain it:

```bash
# Tell the user immediately before this command that sudo needs a YubiKey touch.
sudo -v
sudo fm_status stop && sudo traffic_ctl server drain
sleep 10
```

Dev RPMs commonly reuse the same NEVRA while changing the embedded Git
revision. `yum upgrade` skips an already-installed NEVRA, so reinstall in that
case:

```bash
NEW_NAME=$(rpm -qp --qf '%{NAME}' "$RPM_PATH")
NEW_NEVRA=$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "$RPM_PATH")
INSTALLED_NEVRA=$(rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "$NEW_NAME" 2>/dev/null || true)

if test "$INSTALLED_NEVRA" = "$NEW_NEVRA"; then
  sudo yum reinstall -y "$RPM_PATH"
else
  sudo yum upgrade -y "$RPM_PATH"
fi

sudo systemctl restart "$ATS_UNIT"
```

## Smoke test

Verify the unit is active, its PID changed, the new RPM metadata is installed,
ATS is no longer internally draining, and ATS reports full initialization.

`fm_status stop` and `traffic_ctl server drain` control separate state. The
restart clears the in-memory ATS drain flag. Do not run `traffic_ctl server
drain` again after the restart: leave the host out of rotation solely through
the stopped `fm_status` healthcheck files, so the user can later return it to
rotation with only `fm_status start`.

```bash
test "$(systemctl is-active "$ATS_UNIT")" = active
NEW_PID=$(systemctl show -p MainPID --value "$ATS_UNIT")
test -n "$NEW_PID"
test "$NEW_PID" != "$OLD_PID"
rpm -qi "$NEW_NAME"

# Wait for the management socket AND for initialization to finish. The socket
# answers within a second or two, while initialized_done stays "false" for
# several seconds after that.
ATS_STATUS=
for _ in $(seq 1 60); do
  ATS_STATUS=$(traffic_ctl server status 2>/dev/null) || { sleep 1; continue; }
  printf '%s\n' "$ATS_STATUS" \
    | grep -Eq '"initialized_done"[[:space:]]*:[[:space:]]*"true"' && break
  sleep 1
done

test -n "$ATS_STATUS"
printf '%s\n' "$ATS_STATUS" | grep -Eq '"initialized_done"[[:space:]]*:[[:space:]]*"true"'
printf '%s\n' "$ATS_STATUS" | grep -Eq '"is_draining"[[:space:]]*:[[:space:]]*"false"'
```

Confirm the installed RPM's `Git Revision` (in `rpm -qi`) matches the dev
branch commit the user expects.

**Do not use `timeout 90 bash -ic 'ts_diags'` for this.** `timeout` sends
SIGTERM, an interactive bash ignores it, and the command never returns. Hosts
accumulate orphaned `ts_diags` processes from past deployments this way. If it
has already hung, the deploy itself is complete; kill it and confirm with
`traffic_ctl server status`:

```bash
pkill -9 -f "bash -ic ts_diags"
```

### Prove it actually serves

The checks above only prove ATS started. The host is out of rotation and gets
no traffic, so nothing else will notice a build that starts and then fails to
serve. Send at least one request locally:

```bash
curl -s -o /dev/null -w 'http_code=%{http_code} time=%{time_total}\n' \
  -H 'Host: www.yahoo.com' http://127.0.0.1:80/ --max-time 15
```

Then exercise whatever the change actually touched; no generic check covers
that. For a TLS change, drive a real handshake and, when session resumption is
involved, confirm a session is issued and then reused:

```bash
S=/tmp/smoke.sess; rm -f "$S"
REQ='GET / HTTP/1.1\r\nHost: www.yahoo.com\r\nConnection: close\r\n\r\n'
for ARG in "-sess_out $S" "-sess_in $S"; do
  printf "$REQ" | timeout 20 openssl s_client -connect 127.0.0.1:443 \
    -servername www.yahoo.com -tls1_3 $ARG -ign_eof 2>&1 \
    | grep -E '^New,|^Reused,|HTTP/1.1 [0-9]{3}'
done
rm -f "$S"
```

Expect `New,` then `Reused,`, each followed by a 200. Repeat with `-tls1_2`
when the change is not specific to TLS 1.3. Also read any metric the change
added, to confirm it is not firing unexpectedly:

```bash
traffic_ctl metric get <the.metric.your.change.added>
```

## Rollback

If ATS enters a restart or crash loop, roll back to the NEVRA recorded before
the install, from the verified stack's repository, and restart the discovered
unit:

```bash
sudo yum downgrade --enablerepo=edge_rpms-test <previous_nevra>
# Use edge_rpms-current instead when that was the verified stack.
sudo systemctl restart "$ATS_UNIT"
```

Do not reissue drain. Repeat the smoke-test initialization and drain-state
checks above.

## Report

In every outcome, report to the user:

- The installed package NEVRA and its Git revision.
- The ATS unit and its new PID.
- The smoke-test results.
- The `fm_status` state (still stopped, host out of rotation) and the ATS drain
  state (not draining), stated explicitly.

Remind the user the host is out of rotation until they run `sudo fm_status
start`.

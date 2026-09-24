---
name: build-dev-rpm
description: Build a development RPM of Traffic Server (or an edge plugin) from a dev branch using the production edge-build scons build in a container on a build host. Use when asked to build a dev RPM, test RPM, or current RPM from a branch.
---

# Build a Dev RPM

A dev RPM is built the same way production RPMs are: with `yahoo-Edge/edge-build`
(scons + scons-parts) inside a production build container, with the
`Sconstruct` temporarily pointed at your dev branch.

## Required inputs

Get all of these from the user before starting. Do not guess any of them.

| Input | Example | Notes |
| --- | --- | --- |
| Build host | `buildhost.example` or an ssh alias | The machine that runs the build container. It is assigned per person; never assume one. |
| Stack | `test` or `current` | Selects `sdv4/rpm-test` or `sdv4/rpm-current`. RPMs are **not** compatible across stacks, so this must match the host you will deploy to. |
| Repository and branch | `someuser/edge-mirror-trafficserver`, `fix-foo-10-0-x` | The branch must be pushed. Record its HEAD SHA for verification. |
| Build image | `docker.ouroath.com:4443/edge/rhel8.9-base` | The default. A user may instead name a curated image derived from it, or an existing container to reuse. |

If the repository is `edge-mirror-trafficserver`, also note which train the
branch is based on (`10.0.x` or `9.1.x`); it decides which `Sconstruct` group
and part to build.

## Time expectations

A full build takes roughly **15 minutes** on a 24-core host with `-j $(nproc)`,
longer on smaller hosts. The components we work on are leaf nodes, so expect to
"build the world". Repository fetching is several minutes of that and produces
almost no log output (fetches run with `--quiet`). A flat log is not a hung
build; confirm progress with `ps` inside the container.

Failures in the SCM or dependency-check phases surface in **2-3 minutes**,
before any compilation.

## SSH agent access

The build fetches many private repositories over SSH, so the container needs a
working forwarded agent:

- Connect to the build host with agent forwarding (`ssh -A`, or `ForwardAgent
  yes` in the user's ssh config). If the user's key requires a YubiKey touch,
  tell them before each new connection. Recommend `ControlMaster auto` /
  `ControlPath` / `ControlPersist 30m` for the build host so repeated commands
  do not each need a touch.
- Mount the host's `/tmp` into the container (`-v /tmp:/host/tmp`) so the
  forwarded socket is visible, and point `SSH_AUTH_SOCK` at the newest one:

  ```bash
  export SSH_AUTH_SOCK=$(ls -tr /host/tmp/ssh-*/agent.* | tail -1)
  ```

- The socket and its `/tmp/ssh-*` directory are owned by the build host user
  with mode `0600`/`0700`. The container user must have the **same numeric
  UID** to use it, and must have a passwd entry: OpenSSH refuses to run for a
  UID with no passwd entry ("No user exists for uid"). Step 1 sets this up.
  Do not work around permission errors with `chmod 777` on the socket; on a
  shared build host that lets any other user use the forwarded agent.
- That socket belongs to one SSH session to the build host. When that session
  (or its ControlMaster) ends, the path goes stale and later git fetches fail
  with what look like network errors. Re-resolve `SSH_AUTH_SOCK` before every
  git operation and at the top of every build attempt, not once at script
  start. Any reuse of the ControlMaster from the workstation (for example a
  poll every ~10 minutes) keeps it alive.

## Steps

### 1. Create and prepare the build container

The stock `edge/rhel8.9-base` image has no user for you, so create the
container detached and add one. On the build host:

```bash
ssh -A <build_host>
IMAGE=docker.ouroath.com:4443/edge/rhel8.9-base
NAME=<descriptive_container_name>

USERNS=()
docker --version | grep -qi podman && USERNS=(--userns=keep-id)

docker run -d --name "$NAME" --security-opt label=disable "${USERNS[@]}" \
    -v /tmp:/host/tmp "$IMAGE" sleep infinity
```

Pick a container name that describes the work, so it can be found later for
rebuilds and for the deploy-dev-rpm skill. `label=disable` lets the container
reach the socket under SELinux. On rootless podman, `--userns=keep-id` maps
your host UID into the container unchanged (with plain docker, UIDs already
match the host).

As root in the container, give your UID a passwd entry (keep-id may already
have added one), a home directory, and passwordless sudo, which the build
needs to `dnf install` missing SDK packages:

```bash
docker exec -u root -e HUSER="$(id -un)" -e HUID="$(id -u)" "$NAME" bash -c '
  getent passwd "$HUID" >/dev/null || useradd -M -u "$HUID" -g users -s /bin/bash "$HUSER"
  U=$(getent passwd "$HUID" | cut -d: -f1)
  H=$(getent passwd "$HUID" | cut -d: -f6)
  mkdir -p "$H" && chown "$HUID" "$H"
  echo "$U ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/dev-rpm-build
  chmod 440 /etc/sudoers.d/dev-rpm-build
'
```

Then, as that user, accept GitHub's host key on first use so non-interactive
fetches do not stop at a prompt, and verify the agent works:

```bash
docker exec -u "$(id -u)" "$NAME" bash -c '
  mkdir -p ~/.ssh && chmod 700 ~/.ssh
  printf "Host *\n    StrictHostKeyChecking accept-new\n" >> ~/.ssh/config
  chmod 600 ~/.ssh/config
  export SSH_AUTH_SOCK=$(ls -tr /host/tmp/ssh-*/agent.* | tail -1)
  ssh-add -l && ssh -T git@github.com
'
```

`ssh-add -l` must list keys, and `ssh -T` must greet the user (it exits 1 even
on success). Use the SSH host form the user's GitHub access requires if it is
not plain `git@github.com`. A "permission denied" on the socket means the UIDs
do not match; stop and investigate rather than loosening permissions.

Run all later commands in the container as your UID
(`docker exec -it -u "$(id -u)" "$NAME" bash`). A curated image that already
has the user, sudo, and SSH config can skip this setup, but still needs the
agent check.

### 2. Clone edge-build and select the stack

Inside the container:

```bash
export SSH_AUTH_SOCK=$(ls -tr /host/tmp/ssh-*/agent.* | tail -1)
cd ~
git clone <ssh-url-for yahoo-Edge/edge-build> edge-build
cd edge-build
git checkout sdv4/rpm-test      # or sdv4/rpm-current
```

Use the clone URL form that works with the user's GitHub SSH access. The clone
must be named `edge-build`; the RPMs land in `~/edge-build/dist/`, which the
deploy-dev-rpm skill relies on.

### 3. Point the Sconstruct at the dev branch

Find the group and the RPM part for the component. Groups change over time, so
read the current `Sconstruct` rather than relying on memory:

```bash
grep -n -E '^\s*EdgeGroup\(' Sconstruct          # which groups this stack builds
grep -n -E 'major_version == Version|ats_release_version =|ats_part_name_version =' Sconstruct
```

At the time of writing, both stacks build `EdgeGroup(10.1)` (sourced from the
`10.0.x` train, `ats_release_version = "10.0.0_<N>"`) and `EdgeGroup(9.2)`
(sourced from `9.1.x`, `"9.1.10_<N>"`). Edit the group whose
`ats_release_version` matches your branch's train.

For Traffic Server, change `ats_source` in that group to your fork and branch,
and set `VERSION` so the dev RPM is recognizable. A common convention is the
current release number plus 100 (release `10.0.0_182` → dev `10.0.0.282`):

```diff
         elif major_version == Version("10.1.*"):
             ats_release_version = "10.0.0_182" # 10.1
             ats_source = dict(
                 server="github.com",
-                repository="yahoo-Edge/edge-mirror-trafficserver",
-                ref=ats_release_version,
-                VERSION=None,
+                repository="<your_fork_owner>/edge-mirror-trafficserver",
+                ref="<your-dev-branch>",
+                VERSION="10.0.0.282",
             )
```

For a plugin, change its `ScmGit(...)` to your repository and branch and add a
`VERSION`:

```diff
     Part(
         f"ats_crumb_generator-{major_version}",
         "ats_crumb_generator.part",
-        scm_type=ScmGit(repository="media-edge-plugins/ats_crumb_generator", branch="v1.0.8"),
+        scm_type=ScmGit(repository="<your_fork_owner>/ats_crumb_generator", branch="<your-dev-branch>"),
+        VERSION="v1.0.9",
         **crumb
     )
```

Show the user the `git diff` of the `Sconstruct`. These edits are local to the
container; never push them.

### 4. Determine the RPM part name

Build the `_rpm` part, not the plain build part (the RPM part depends on the
build part, so it builds both). Naming is not consistent, so find it in the
`Sconstruct`:

- Traffic Server: `trafficserver{ats_part_name_version}_rpm`, for example
  `trafficserver10.1_rpm` or `trafficserver9.1.10_rpm`.
- Plugins: grep for the component and look for the `Part(..._rpm...)` line.

```bash
$ grep -n carp Sconstruct
        f"carp-{major_version}",
        "carp.part",
        Part(f"carp_rpm-{major_version}",
             "carp.rpm.part",
# Part name: carp_rpm-10.1 (or carp_rpm-9.2)
```

### 5. Build

Drive the build with a script inside the container rather than an inline
command chain:

```bash
cat > ~/dobuild.sh <<'EOS'
#!/bin/bash
cd ~/edge-build || exit 9
export SSH_AUTH_SOCK=$(ls -tr /host/tmp/ssh-*/agent.* | tail -1)
source bootstrap.sh -v
echo "=== BOOTSTRAP_EXIT=$? ==="
scons -j "$(nproc)" --tc=gcc_12 --cfg=release --stack-version=2.0 XKCP_BUILD_TYPE=SSSE3 <part_name>
echo "=== SCONS_EXIT=$? ==="
EOS
chmod +x ~/dobuild.sh
```

Check the `scons` flags against the `edge-build` README or recent CI jobs if
the toolchain may have changed (for example a newer `--tc`).

From the build host, outside the container:

```bash
docker exec -d -u "$(id -u)" <container> bash -c "nohup ~/dobuild.sh > ~/build.log 2>&1 < /dev/null &"
docker exec -u "$(id -u)" <container> tail -n 40 ~/build.log
```

Poll for the `SCONS_EXIT` marker; it is the only reliable completion signal,
and its value says whether the build succeeded.

These fail quietly, so check them first when something appears to do nothing:

- **No `set -u` or `set -o pipefail` in the script.** `bootstrap.sh` sources
  `/etc/bashrc`, which reads `BASHRCSOURCED` unguarded; nounset kills the
  bootstrap with `/etc/bashrc: line 12: BASHRCSOURCED: unbound variable`, which
  looks like a broken image. Check return codes explicitly instead.
- **`docker exec -d` with an inline `source bootstrap.sh && scons` chain runs
  nothing** and creates no log. Use the script.
- **`bootstrap.sh` must be sourced in the same shell as `scons`**, which is why
  both are in the script.
- **Shell aliases and rc-file helpers do not exist** in non-interactive
  `docker exec` shells. Spell out commands such as the `SSH_AUTH_SOCK` export.

### 6. Rebuild after updating the branch

Remove only the component's checkout, its build directory, and its previously
built RPMs, then rerun the script. Removing all of `_scm` or `_build` forces
rebuilding the world.

```bash
ls _scm _build/build_release_posix-x86_64_gcc_12   # find the component's dirs
rm -rf _scm/trafficserver10.1* _build/build_release_posix-x86_64_gcc_12/trafficserver10.1* dist/*10.0.0*
```

## Failures to expect on the first run

The build usually needs two or three attempts. These are ordinary and are not
caused by your branch. Re-running is cheap because completed work is cached.

**Missing system packages.** The dependency check fails before compiling and
prints the exact command:

```
Parts: Error!: Required packages are missing
 please install via running:
 sudo dnf install -y edge2.0-libicu73.2 edge2.0-libicu73.2-devel
```

Run that command in the container and rebuild, or rebuild with
`--install-sdk-depends`.

**Transient fetch failures.** Repository fetches fail intermittently; rerun.
If fetches start failing partway through a long build, suspect a stale
`SSH_AUTH_SOCK` first (see above).

**A broken source pin on a part you do not care about.** The SCM phase resolves
every part in the `Sconstruct`, including other groups, so an unrelated part can
fail your build. The signature is a `fatal:` line well above the summary error:

```
fatal: ambiguous argument 'origin/v1.0.9': unknown revision or path not in the working tree.
Parts: Error!: Scm task failed for Part ats_crumb_generator-9.2
```

That means the `Sconstruct` declares `branch="v1.0.9"` while `v1.0.9` exists
only as a **tag**; scons-parts resolves a branch as `origin/<name>`. Confirm on
GitHub, then change that entry to `tag=` locally in the container. Do not push
such a fix as part of dev-RPM work. A transient failure clears on retry; a
broken pin never will.

## Verification

Before waiting on the compile, confirm the checkout of your part used your
branch. Search the log for:

```
cd .../_scm/trafficserver10.1 && git reset --quiet --hard <your-branch>
```

When the build finishes, the RPMs are in `~/edge-build/dist/`. Verify the RPM
embeds the expected commit:

```bash
rpm -qp --info ~/edge-build/dist/<rpm_name> | grep "Git Revision"
```

The revision must equal the dev branch HEAD SHA recorded at the start. Report
to the user: the container name, the build host, the RPM file name(s), the stack,
and the Git revision. Those are the inputs the deploy-dev-rpm skill needs.

---
name: release-edge
description: Create a Yahoo Edge Traffic Server release on the 9.1.x or 10.0.x train. Tags the edge-mirror-trafficserver branch with an annotated release message, pushes the tag, and opens the edge-build sdv4/rpm-test PR that bumps the release number. Use when asked to "cut", "create", or "tag" an edge release.
---

# Create an Edge Traffic Server Release

A release is an annotated git tag on one of the release trains in
`yahoo-Edge/edge-mirror-trafficserver`, followed by a one-line bump PR in
`yahoo-Edge/edge-build` against `sdv4/rpm-test`.

| Train branch | Tag form | RPM version form |
| --- | --- | --- |
| `9.1.x` | `9.1.10_<N>` | `9.1.10.<N>` |
| `10.0.x` | `10.0.0_<N>` | `10.0.0.<N>` |

`<N>` increments by exactly one per release on that train. The tag uses an
underscore; commit messages and PR titles use the RPM form with a period.

If the user did not say which train, ask. Do not guess.

## GitHub identity

Both repositories are in the `yahoo-Edge` EMU org. If the `gh-identity` skill
is available, follow it (use the `gh-yahoo` wrapper and always pass `-R`).
Never use a `gh` identity that returns a bare 404 for these repos.

## Step 1: Prepare a release checkout

Throughout, `$TRAIN` is `9.1.x` or `10.0.x`, `$BASE` is `9.1.10` or `10.0.0`,
and `$UP` is the remote whose URL points at
`yahoo-Edge/edge-mirror-trafficserver` (find it with `git remote -v`; it is
often named `upstream`, but check).

`logScraper.py` runs `git checkout $TRAIN` in the directory it is given, so
never point it at a working tree that has other work in it. Use a checkout
where the local `$TRAIN` branch is (or can be) checked out cleanly:

```bash
git fetch $UP --tags --prune
git worktree list   # reuse a worktree that already has $TRAIN checked out
# otherwise create one in the scratchpad:
git worktree add <scratchpad>/release-$TRAIN $TRAIN
```

In that release checkout:

```bash
git switch $TRAIN
git merge --ff-only $UP/$TRAIN
git status --short                         # must be empty
test "$(git rev-parse HEAD)" = "$(git rev-parse $UP/$TRAIN)"
```

Stop and report if the fast-forward fails or the local branch has commits
that are not on `$UP/$TRAIN`. The tag must land on the upstream branch tip.

## Step 2: Determine the previous and new tag

```bash
PREV=$(git tag -l "${BASE}_*" --sort=-v:refname | head -1)
git merge-base --is-ancestor $PREV HEAD    # must succeed
git log --oneline $PREV..HEAD              # must be non-empty
```

Set `N` to the previous number plus one and `NEW=${BASE}_$N`. Confirm the new
tag does not already exist locally or remotely:

```bash
git rev-parse -q --verify "refs/tags/$NEW" && echo "EXISTS locally"
git ls-remote --tags $UP "refs/tags/$NEW"   # must print nothing
```

If `$PREV..HEAD` is empty, there is nothing to release: stop and tell the user.

## Step 3: Draft the tag message

Get `logScraper.py` from `yahoo-Edge/edge-build-ytools`. Look for an existing
clone first (for example a sibling `ytools` or `edge-build-ytools` directory);
otherwise clone it into the scratchpad. It needs GitPython; if
`import git` fails, run it through `uv run --project <ytools-dir>`.

```bash
<ytools>/logScraper.py --branch $TRAIN --dir <release-checkout> \
    --start $PREV --end HEAD --patch_version $N > <scratchpad>/release-$NEW.txt
```

Sanity check the draft: the header must read `Version $NEW (<date>, <authors>)`.
If the header version is not `$NEW`, stop — the train mapping in
`logScraper.py` and this skill disagree.

### Expand merges

`logScraper.py` lists only first-parent commits, so a merge (for example an
upstream open source or `sec-9.2.x` merge) appears as a single line. Each
merge must be expanded into the commits it brought in. Find them:

```bash
git log --first-parent --merges --format='%H %s' $PREV..HEAD
```

For each merge commit `M`, list the non-merge commits it introduced:

```bash
git log --no-merges --format='%al %s' $M^1..$M^2
```

Under the merge's bullet in the draft, add each of those commits as an
indented sub-bullet, dropping intermediate "Merge ..." noise:

```
* sec-9.2.x merge #1282
  * brian.neradt [9.2.x] Fix mTLS for TLS resumption scenarios (#645)
  * e_zelkowitz Drop the special case for badly formed 302 responses
```

`git log --graph --format='%al %s %d' $PREV..HEAD` is useful for checking
the result against the actual history.

### Final format

Put one blank line between the header and the bullet list. The final message
should look like:

```
Version 9.1.10_191 (09/14/2026, brian.neradt)

* ci: pin CI to x86 runners (#1279)
* sec-9.2.x merge #1282
  * brian.neradt [9.2.x] Fix mTLS for TLS resumption scenarios (#645)
  * e_zelkowitz Drop the special case for badly formed 302 responses
```

If there are no merges, the draft is used as-is apart from the blank line.

## Step 4: Create and push the tag

```bash
git tag -a -F <scratchpad>/release-$NEW.txt $NEW
git show --no-patch $NEW                   # verify message and target commit
test "$(git rev-parse $NEW^{commit})" = "$(git rev-parse $UP/$TRAIN)"
git push $UP refs/tags/$NEW
git ls-remote --tags $UP "refs/tags/$NEW"  # must now print the tag
```

Push only the tag. Never push the branch, force-push, or move an existing tag.
If anything is wrong after pushing, stop and tell the user rather than
deleting the remote tag yourself.

## Step 5: Open the edge-build PR

Work in a clone of `yahoo-Edge/edge-build`. Reuse an existing clone if there is
one (identify the remote pointing at `yahoo-Edge/edge-build` as `$EB_UP` and
the user's fork remote as `$EB_FORK`); otherwise clone into the scratchpad.
Do not disturb the clone's current checkout — use a worktree:

```bash
git -C <edge-build> fetch $EB_UP sdv4/rpm-test
BR=pr_$(echo $NEW | tr . _)                 # e.g. pr_10_0_0_207
git -C <edge-build> worktree add -b $BR <scratchpad>/edge-build-$NEW $EB_UP/sdv4/rpm-test
cd <scratchpad>/edge-build-$NEW
```

The version lives in `Sconstruct` as
`ats_release_version = "<tag>"`. Confirm the current value is exactly `$PREV`
before editing:

```bash
grep -n "\"$PREV\"" Sconstruct             # must be exactly one line
perl -pi -e "s/\"\Q$PREV\E\"/\"$NEW\"/" Sconstruct
git diff
git diff --numstat                         # must be: 1  1  Sconstruct
```

If `Sconstruct` does not contain `$PREV` (for example it holds an older tag),
or the diff is anything other than a single line changing `$PREV` to `$NEW`,
stop and tell the user. Something went wrong.

Commit and open the PR. Both the commit subject and PR title are
`Traffic Server $BASE.$N` (period, not underscore). No commit body and no PR
description.

```bash
RPMVER=${BASE}.$N                          # e.g. 10.0.0.207
git commit -am "Traffic Server $RPMVER"
git push $EB_FORK $BR
gh-yahoo pr create -R yahoo-Edge/edge-build --base sdv4/rpm-test \
    --head <fork-owner>:$BR --title "Traffic Server $RPMVER" --body ""
```

Do not add co-author trailers or generated-by lines to this commit or PR; they
are intentionally one-liners. Do not merge the PR.

## Step 6: Hand off for review

In the trafficserver release checkout, show the output of:

```bash
git log --decorate --graph --oneline --first-parent | head -5
git show --oneline --decorate -s
```

The second command should show `$NEW` decorating `HEAD` alongside
`$UP/$TRAIN`. Also show the final tag message (`git show --no-patch $NEW`).

Then give the user a clickable link to the edge-build PR and tell them that
if everything looks good, they can merge the PR.

Once the PR is open, remove the edge-build scratchpad worktree
(`git worktree remove`). Keep the trafficserver release checkout so the user
can run the review commands there, and tell them its path.

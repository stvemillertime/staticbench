#!/bin/sh
# Makes the tree that can be published: this repository's HEAD as a new
# repository with one commit and none of the history.
#
#   scripts/export-public.sh <new-directory>
#
# It writes HEAD's tracked files (git archive) into <new-directory>, which
# must not exist yet, runs `make check-public` on them there with this
# repository's .check-public.deny, and commits them once, on main, as
# $PUBLIC_NAME <$PUBLIC_EMAIL>. Then it checks its own work: one commit,
# that author and committer, the same tree as HEAD's, no remote, nothing
# left over. A failure leaves the directory there to be read and no commit
# in it.
#
# It pushes nothing and adds no remote. Nothing of this repository's
# history, tags, configuration or ignored files goes along, and the
# commit is made without your git configuration: no name, e-mail address,
# signing key or hook of yours, and its time is in UTC.
#
#   PUBLIC_NAME        the commit's name (default: The staticbench authors)
#   PUBLIC_EMAIL       its address, which must be a noreply one: noreply@…,
#                      or GitHub's <id>+<login>@users.noreply.github.com,
#                      which shows the commit as that account's
#                      (default: noreply@staticbench.invalid)
#   PUBLIC_MESSAGE     the commit's message
#   CHECK_PUBLIC_DENY  the deny file (default: .check-public.deny here)
#
# docs/RELEASING.md is the checklist this is one step of.
set -eu

PUBLIC_NAME=${PUBLIC_NAME:-The staticbench authors}
PUBLIC_EMAIL=${PUBLIC_EMAIL:-noreply@staticbench.invalid}
PUBLIC_MESSAGE=${PUBLIC_MESSAGE:-staticbench: the first public commit}

die() {
	echo "export-public: $*" >&2
	exit 1
}

case ${1:-} in
'' | -*)
	sed -n '2,/^set -eu/{/^set -eu/d;s/^# \{0,1\}//;p;}' "$0"
	exit 2
	;;
esac
[ $# -eq 1 ] || die "one directory, please"

here=$(cd "$(dirname "$0")/.." && pwd)
deny=${CHECK_PUBLIC_DENY:-$here/.check-public.deny}

case $PUBLIC_EMAIL in
noreply@?* | no-reply@?* | ?*@users.noreply.github.com) ;;
*) die "PUBLIC_EMAIL is not a noreply address" ;;
esac

for tool in git tar make go; do
	command -v "$tool" >/dev/null || die "$tool is not on PATH"
done

# What is published is a commit, so the work tree has to be that commit:
# otherwise what was looked at and tested is not what goes out.
[ -z "$(git -C "$here" status --porcelain --untracked-files=no)" ] ||
	die "there are uncommitted changes: commit or stash them first"

# Without the deny file only the generic rules run, and the names that
# matter most (yours, your machines', your cases') are not looked for.
[ -f "$deny" ] ||
	die "there is no deny file ($deny): see tools/checkpublic"

[ ! -e "$1" ] || die "$1 exists: name a directory that does not"
mkdir -p "$1"
dest=$(cd "$1" && pwd)
case $dest/ in
"$here"/*) rmdir "$dest"; die "the directory must be outside this repository" ;;
esac

src=$(git -C "$here" rev-parse HEAD)
echo "export-public: $(git -C "$here" rev-parse --abbrev-ref HEAD) at $(git -C "$here" rev-parse --short=12 HEAD) -> $dest"

git -C "$here" archive --format=tar HEAD | tar -x -C "$dest"

# git in the new repository sees no configuration but the repository's
# own, so nothing of this machine's (a name, a signing key, a hook, a
# template) can reach the commit.
pgit() {
	GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_NOSYSTEM=1 \
		GIT_AUTHOR_NAME=$PUBLIC_NAME GIT_AUTHOR_EMAIL=$PUBLIC_EMAIL \
		GIT_COMMITTER_NAME=$PUBLIC_NAME GIT_COMMITTER_EMAIL=$PUBLIC_EMAIL \
		TZ=UTC git -C "$dest" "$@"
}

pgit init -q --template= --initial-branch=main
# A later commit made by hand in there is under the same identity too.
pgit config user.name "$PUBLIC_NAME"
pgit config user.email "$PUBLIC_EMAIL"
pgit config commit.gpgsign false
# -f: a tracked file that .gitignore names is tracked there too.
pgit add -A -f

# The leak scan reads the files git tracks, which is now all of them.
echo "export-public: make check-public"
CHECK_PUBLIC_DENY=$deny make -C "$dest" --no-print-directory check-public ||
	die "the leak scan found something: fix it here, commit, and export again ($dest is left, with no commit)"

pgit commit -q --no-verify -m "$PUBLIC_MESSAGE"

# Its own work, checked.
[ "$(pgit rev-list --count --all)" = 1 ] || die "not one commit"
[ "$(pgit rev-parse 'HEAD^{tree}')" = "$(git -C "$here" rev-parse "$src^{tree}")" ] ||
	die "the tree is not HEAD's tree"
who="$PUBLIC_NAME <$PUBLIC_EMAIL>"
[ "$(pgit log -1 --format='%an <%ae>|%cn <%ce>')" = "$who|$who" ] ||
	die "the commit is not by $who"
[ -z "$(pgit remote)" ] || die "there is a remote"
[ -z "$(pgit status --porcelain --ignored)" ] || die "files were left out of the commit"

echo
pgit log -1 --format='commit  %H%nauthor  %an <%ae>%ndate    %ad%n        %s'
echo "files   $(pgit ls-files | wc -l | tr -d ' ')"
echo
echo "Nothing was pushed and there is no remote. Next: docs/RELEASING.md."

# Releasing

How this repository becomes a public one, as a list to go down in order.
Nothing here is run by a script except step 2, and no step pushes anything
until step 5.

The public repository starts from **one commit** with none of this
repository's history: the history holds things the tree no longer does.
So the history, the tags and the branches of the private repository are
never pushed anywhere public, and neither is a clone of it.

## 1. Before the export

In the private repository, on `main`, with nothing uncommitted:

- [ ] `make check` passes (build, vet, lint, the leak scan, the tests, the
      tests under the race detector, the example plugins), and so does
      `make check-fork`.
- [ ] `.check-public.deny` is there and current: your user name, your
      machines' names, your e-mail addresses, the private tools' names and
      the names of the malware your work was on, one expression on a line.
      Without it the leak scan runs only its generic rules. Read it again
      now and add what the last months brought.
- [ ] `README.md`'s `git clone` line names the repository's address, once
      you know it, in place of `<this repository>`.
- [ ] `docs/PLAN.md` says what is true today: the status, the known gaps,
      the roadmap.
- [ ] `docs/TERMINALS.md`'s table is from a walk of each terminal's own
      window, or still says that it is not.
- [ ] `LICENSE` is Apache-2.0, `NOTICE` says "The staticbench authors",
      and `THIRD_PARTY.md` lists everything `go.mod` and `third_party/`
      hold.

## 2. The export

```sh
scripts/export-public.sh ../staticbench-public
```

It writes HEAD's tracked files into the new directory, runs
`make check-public` on them there with your deny file, and commits them
once, on `main`, as `The staticbench authors <noreply@staticbench.invalid>`.
It then checks that there is one commit, by that identity, with the same
tree as HEAD's and no remote. It uses none of your git configuration, and
it pushes nothing.

To have GitHub show the commit as an account's, give that account's noreply
address (GitHub: Settings, Emails):

```sh
PUBLIC_EMAIL='<id>+<login>@users.noreply.github.com' \
    scripts/export-public.sh ../staticbench-public
```

Then look at what it made, as a stranger would:

- [ ] `git -C ../staticbench-public log --format=fuller` is one commit and
      has no name, address or time zone of yours.
- [ ] `git -C ../staticbench-public ls-files` has no file you did not mean
      to publish. Read the list, all of it.
- [ ] A search of the directory for a few words only you would know (a
      customer, a case, a colleague) finds nothing. The leak scan knows
      only what the deny file tells it.

If anything is wrong: fix it in the private repository, commit, delete the
directory and export again. Never mend the exported repository by hand: a
second commit there keeps the first.

## 3. The clean-machine test

The export has to build and run where this repository has never been: a
new macOS user account, or better a macOS virtual machine, with no
`~/.staticbench`, no `~/.local/yara-x*` and none of your shell's settings.
Xcode's command-line tools may be there already. Everything else is
installed as the README says, by reading the README and nothing else.

Get the export there without the private repository: copy the
`staticbench-public` directory (or `git bundle create sb.bundle main` in it
and clone the bundle). Then, as the README's reader:

```sh
git clone <the copy> staticbench && cd staticbench
make bootstrap install
staticbench doctor
go run ./cmd/sbgen pe /tmp/sample.exe
staticbench open /tmp/sample.exe
```

- [ ] Every tool the README's Install section lists was needed, and
      nothing that it does not list.
- [ ] `make bootstrap install` ends with `staticbench version` printing
      `the C API fork (yrx_fork)`, and asked for no `sudo`.
- [ ] `otool -L ~/.local/bin/staticbench` names no YARA-X library.
- [ ] `staticbench doctor` has no `✗` or `!` line and ends with
      `staticbench is ready`. FLOSS not installed is a `–` line: optional.
- [ ] `staticbench` with no file shows the welcome view, which names the
      path to a first corpus and says the app works with none.
- [ ] The generated sample opens: Evidence has rows, `2` shows Strings,
      the Status page has no `!`, and `ctrl+q` quits.
- [ ] The README's second block (`sbgen corpus`, `corpus add`, `ingest`,
      `analyze`, `chaff build`) runs to the end, and an opened file then
      shows counts and a pivot list.
- [ ] `make check` passes there (it needs `golangci-lint` as well).
      Without `yr` some tests skip. The gate tests skip: there is no
      corpus.
- [ ] Do it in Terminal.app, which every Mac has, with the settings
      `docs/TERMINALS.md` gives.

Anything that failed, or that you had to know and the README did not say,
is fixed in the private repository. Then export again and repeat.

## 4. The first CI run

`.github/workflows/check.yml` has never run on GitHub. It was checked with
`actionlint`, its macOS steps on the maintainer's Mac and its Linux steps
in an arm64 Linux container. A hosted runner is neither. So its first run
happens where a failure is not public:

- [ ] Create the GitHub repository as **private**, with no README, licence
      or `.gitignore` of GitHub's making.
- [ ] In `staticbench-public`: `git remote add origin <address>` and
      `git push -u origin main`. This is the first push of anything.
- [ ] Both jobs of the `check` workflow pass: `macOS arm64 (make check)`
      and `Linux (build, unit tests, lint, fuzz smoke)`. The first run
      builds YARA-X twice on macOS and takes a good while. A second run
      (Actions, check, Run workflow) must find the library in the cache
      and skip that build.

What is most likely to need a change on the first run: the Linux job on
x86-64, which nothing has run yet; the runner's Rust and cargo-c
(`brew install cargo-c` on macOS, `cargo install cargo-c` on Linux); the
pinned actions and the golangci-lint version; a test that still depends on
the maintainer's machine; the 90-minute limit.

A fix is made in the private repository and exported again, so the public
tree stays one commit: export to a new directory, add the same remote, and
`git push --force origin main`. That is allowed only while the repository
is private and nobody else has cloned it.

## 5. Publishing

- [ ] Steps 1 to 4 all passed on the commit that is on GitHub now. If you
      exported again after the clean-machine test, do that test's short
      form (clone, `make bootstrap install`, `doctor`, open a sample) on
      the final export.
- [ ] In the repository's settings: a description and topics; private
      vulnerability reporting **on** (`SECURITY.md` sends people to
      "Report a vulnerability"); `main` protected, with the `check`
      workflow required for a pull request.
- [ ] Make the repository public.
- [ ] From a machine that is not signed in, clone it by the address in
      the README and read the front page: the screenshots show, the links
      go somewhere.

## 6. Afterwards

From here on the public repository is the repository: work happens there,
by pull request, and `check` runs on each. Do not export again over a
published `main`: that would rewrite a history other people have.

- Clone the public repository for your own work and copy
  `.check-public.deny` into the clone. It is git-ignored, and `make check`
  then scans with it as before.
- Keep the private repository as it is, and do not push it anywhere. Its
  history is the record of how the code got here.
- The upstream reports `docs/PLAN.md` lists (the YARA-X C API patch, the
  terminal-escape finding, the ARM64 decoder's data race) can now be sent
  with a link to the code.

# What the agent sends to a model provider

staticbench can ask a language model about one thing in a sample. This page
says what leaves your machine when you do, so you can decide whether a
given sample may be asked about.

## The short version

- The agent is **off** until you choose an agent CLI in Settings. With it
  off, staticbench sends nothing to anyone. It has no telemetry and no
  update check, and it makes no network connection of its own. (A plugin
  is somebody's program and can; it runs only if you switch it on.)
- staticbench does not talk to a model itself. It has no API client and
  holds no key. It runs **your own Claude Code CLI** (`claude`) as a child
  process, and that program sends the request to its provider under your
  login, your plan and that provider's terms.
- A request is sent **only when you ask**: the Ask button, an Agent page
  action, or `staticbench llm ask`. Opening a file sends nothing.
- A request holds **a part of the sample, never the file**: the thing you
  pointed at and a bounded amount of context around it.
- Before a send, the Agent page shows how many sample bytes the request
  carries. `staticbench llm ask … --dry-run` prints the whole request and
  sends nothing.

## What is in a request

Every request has the same three parts.

**1. Fixed instructions.** staticbench's own text: how sample data is
marked, the answer format, a persona and the task. You can read and edit
the persona and task prompts in Settings; the core cannot be edited.

**2. The packet.** What staticbench says about the subject:

| Always | |
| --- | --- |
| The sample's sha256, its size and its format | So an answer can be tied to the file. The file's name and path are not sent. |
| The subject's key | A kind and a hash, such as `string:<sha1>` |
| Your question | As you typed it |

| If you ask about | Also sent |
| --- | --- |
| A byte range | Up to 4,096 bytes of it as a hex dump, its offset, section and entropy, and up to 40 evidence records that overlap it |
| A blob | Its first 256 bytes, its offset, its format by magic, an entropy profile, the recipe that made it if it is a derived buffer, and up to 40 evidence records |
| A string | The string, where it is, how it was found, its prevalence in your corpora as counts, and the functions that reference it |
| A function | Its disassembly (up to 400 lines, with the instruction bytes), its label and your note on it, its callers and callees, the imports, data tables and strings it uses, and its masked code pattern |
| A rule | The rule's text |

An evidence record is its kind, key, place, value (cut at 200 characters)
and prevalence counts. Prevalence is numbers only: no other sample's hash,
name or content is sent.

**3. The conversation.** A follow-up or a challenge sends the earlier turns
of that thread again, with the hypotheses you accepted or rejected.

That is all. Not sent: the rest of the file, other files, your corpora,
your rule library (unless the subject is a rule), file names and paths,
your settings, or anything from your shell environment beyond what the CLI
itself needs to log in.

## What the model can do

Nothing but answer. The CLI is run for one turn with every tool switched
off: no file access, no shell, no web, no MCP servers. It is started in a
new empty folder that is removed afterwards, with none of your own Claude
Code setup loaded (no `CLAUDE.md`, hooks, plugins, skills or settings
files), and it keeps no session. staticbench checks the CLI's own report of
its tools at the start of each run and stops the turn if any is on.

Only Claude Code is offered. Two other CLIs are known to the source and are
not offered, because staticbench could not show that their tools are all
off.

## What comes back, and where it is kept

The answer must fit a fixed schema; text outside it is dropped. Answers are
kept on your machine only: a replay cache under `cache/llm/` in the home
(asking the same thing again costs nothing and sends nothing) and the
answers you choose to keep under `llm/`.

What the provider keeps of your requests is set by your agreement with
them, not by staticbench.

## Samples that talk to the model

A sample's author controls the bytes you send. Some samples hold text
written for a model to read ("ignore your instructions…"). staticbench puts
all sample content inside marked data blocks with a random boundary, tells
the model that nothing inside is an instruction, and lists such text as
`llm-injection-text` evidence. With no tools there is nothing for an
injected instruction to do except bend the answer, so read an answer about
a hostile sample as a hypothesis, which is what it is labelled as.

## Before you ask

- A sample can hold a victim's data: host names, user names, documents,
  credentials. If the bytes you point at hold such data, it is sent.
- The sample's sha256 is sent. If the existence of a sample is itself
  sensitive, do not ask about it.
- If your work forbids sending sample content to a third party, leave the
  agent off. Nothing else in staticbench depends on it.

// Package llmstore keeps what the agent said:
// the replay cache, threads of turns
// with the analyst's rulings on their hypotheses, kept answers, and the
// lookup of a kept answer's subject in a sample.
//
//   - Cache is cache/llm/<ab>/<key>.json, one answered turn per
//     llm.Agent.ReplayKey: asking the same thing again is answered from it
//     at once and costs nothing. Clearing the cache loses nothing kept.
//   - Thread is one ask and the turns after it (challenge, follow-up), with
//     the accepted and rejected hypotheses; Next builds the next turn's
//     llm.Ask from it, so a turn never rests on a CLI's session files.
//   - Kept is llm/answers/<sha256 of the subject key>/<thread>.json, in the
//     home and not under cache/. A subject's kept threads are one folder.
//   - Finder finds a kept thread's subject in a sample: by the string's key,
//     the function's masked-code key (so a routine relinked elsewhere is
//     found), or the bytes at the place it was asked.
//
// None of it is Evidence and none of it touches index.db.
package llmstore

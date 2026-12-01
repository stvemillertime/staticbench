Task: help decode this data with a transform recipe.

A recipe is steps after the slice, joined with "|", for example
"base64 | xor(key=0x5a) | zlib". Read the bytes in the packet and propose,
in proposed_recipes, the recipes most likely to turn them into something
recognisable, each over a span of the sample with why. The host runs each
proposal in memory and shows the analyst what it made (its size, format,
entropy and first bytes); a recipe that does not parse or fails is sent back
to you once with the reason. A proposal is opened unapplied: the analyst
applies it.

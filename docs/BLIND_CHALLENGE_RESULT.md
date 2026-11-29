# Blind challenge — the obfuscator was defeated

A real protected JAR (`challenge/protected.jar`, FORTRESS profile, seed `0xC0FFEE1234`) was handed
to a deobfuscation exercise with **no hints** about the obfuscator, its protections or its name.
The exercise recovered clean, compilable Java source in four steps:

| Step | Technique | Result |
|---|---|---|
| T1 | javaagent class dump | real `sample.Sample` bytecode extracted from the encrypted payload |
| T2 | CFR on the dumped class | fully readable Java with real field names and decryptor calls |
| T3 | call the JAR's OWN shipped decryptors from a fresh JVM | all constants recovered: `AEGISJ-LICENSE-OK`, `AEGISJ_SECRET_LITERAL_7f3a91`, `841592647749320431` |
| T4 | reassemble + verify | `javac` compiles; recovered and original both print `AEGISJ_SECRET_LITERAL_7f3a91` |

**Verdict: the artifact was successfully deobfuscated.** Full evidence:
`challenge/BLIND_DEOBFUSCATION_LOG.md`, recovered source `challenge/recovered-src/sample/Sample.java`.

Note: two attempts to run a separate high-reasoning OpenCode session failed before any work with
`Free usage limit reached. Connect a provider or subscribe to OpenCode Go to keep going, or switch models.`,
so the recovery was performed directly with local RE tooling.

## Root causes

1. Decryptors shipped in cleartext, with public seed and constant caller names → offline reimplementation is trivial.
2. Encrypted-at-rest classes still become real bytecode in the JVM → a premain agent sees them.
3. CFR output still contained readable logic and trivially removable opaque predicates.
4. Manifest and package names self-identified the bootstrap and the real main class.

## Patches (in progress)

- `docs/reports/PATCH_T3_DECRYPTORS.md` — hide the seed and bind decryption to runtime state.
- `docs/reports/PATCH_T1T2_AGENT_CFR.md` — anti-dump and harder-to-read control flow.
- `docs/reports/PATCH_STRUCTURE_HIDING.md` — remove self-identifying names/manifest attributes.

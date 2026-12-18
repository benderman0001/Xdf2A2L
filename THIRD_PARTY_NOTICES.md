# Third-Party Notices & Attribution

`xdf2a2l` is an independent project developed by **GKBitworks** and is not part of
or affiliated with OpenGK.

External community materials referenced by `xdf2a2l` (not linked, not vendored):

- **gk-tuner** (Apache License 2.0, Copyright OpenGK community,
  https://github.com/OpenGK/gk-tuner): XDF stride/origin layout arithmetic,
  `type=3` axis link-resolution semantics, and affine equation grammar in
  `gktuner/core.py` were re-implemented in Python. If any portion is deemed a
  derivative work under Apache-2.0, the Apache License 2.0 terms apply to those
  portions (https://www.apache.org/licenses/LICENSE-2.0).
- **opengk-simk** (OpenGK community): community-maintained Delta-27 TunerPro XDF
  definition files and firmware references used as external integration test
  inputs when present locally; not bundled or redistributed with `xdf2a2l`.
- **MapPackConverter** (MIT License, Copyright (c) 2026 RazAlonn,
  https://github.com/RazAlonn/MapPackConverter): TunerPro XDF dialect rules
  referenced for format semantics; rewritten in Python, not copied.
- **ASAM MCD-2 MC (ASAP2/A2L)**: ASAM standard. Generated A2L files are data
  conforming to the standard, not derivative works of any code.
- **pyA2L** (LGPL v3+ / GPLv2, Copyright Christoph Schueler): optional external
  validation dependency invoked separately by the user. Not linked or vendored.
- **ASAM demo A2L and Bosch EDC16/EDC17 example A2Ls** (distributed with
  pyA2L): consulted as syntax ground truth only.
- **bri3d/a2l2xdf** and **CDFN/ghidra-a2l-constants-importer**: unlicensed
  prior art, consulted for conventions only; no code reused.

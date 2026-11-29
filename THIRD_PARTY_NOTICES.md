# Third-party notices

## JNIC-Rebuild — architecture reference only

`docs/J2C.md` describes a clean-room J2C design informed by the architecture of the local
`JNIC` tree (`C:\Users\SkibidiDario\Downloads\JNIC\JNIC`, “JNIC-Rebuild”). That tree carries
the following MIT notice:

> Copyright Ac 2026 JNIC-Rebuild
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this
> software and associated documentation files (the “Software”), to deal in the Software
> without restriction, including without limitation the rights to use, copy, modify, merge,
> publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons
> to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or
> substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
> INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
> PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE
> FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
> OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
> DEALINGS IN THE SOFTWARE.

No JNIC source file has been copied into AegisJ. The J2C note records the observed stages
(selection, typed stack analysis, per-opcode C emission, `RegisterNatives` registration,
loader resources) so a future clean-room implementation can be reviewed against them.

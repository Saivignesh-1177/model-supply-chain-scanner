<p align="center">
  <img src="docs/header.png" width="100%" alt="model-supply-chain-scanner: Lists every import a pickle, PyTorch or safetensors file would run, without loading it. 6 sample artifacts scanned; 2 / 2 malicious samples flagged; 0 dependencies">
</p>

**`modelscan_lite` is a static scanner that tells you what a pickle, PyTorch or safetensors model file would import and run, without ever loading it.** On the six generated samples it flags both malicious files, sends one to review and rejects a renamed pickle; 27 tests, no dependencies.

[![CI](https://github.com/Saivignesh-1177/model-supply-chain-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Saivignesh-1177/model-supply-chain-scanner/actions/workflows/ci.yml) [![release](https://img.shields.io/github/v/release/Saivignesh-1177/model-supply-chain-scanner)](https://github.com/Saivignesh-1177/model-supply-chain-scanner/releases) [![license](https://img.shields.io/github/license/Saivignesh-1177/model-supply-chain-scanner)](LICENSE)

<img src="docs/demo.svg" width="100%" alt="Terminal recording: modelscan_lite generates six harmless samples and scans them; two are flagged malicious for importing os.getcwd, one needs review, one renamed pickle fails the safetensors header check, two are clean; exit code 2">

The recording above is a real run on Windows (hence the backslashes). The full transcript is in
[docs/demo.txt](docs/demo.txt).

## Quickstart

No dependencies, nothing to install.

```bash
git clone https://github.com/Saivignesh-1177/model-supply-chain-scanner && cd model-supply-chain-scanner
python -m modelscan_lite samples samples     # writes six harmless sample artifacts
python -m modelscan_lite scan samples        # exit code 2: something in there would run code on load
```

The "malicious" samples import `os.getcwd`, which only reads the current directory if someone did load them.
They are assembled from pickle opcodes byte by byte, so the generator never builds a live payload object and
nothing is ever unpickled. A real attack puts `os.system` or `subprocess.Popen` in the same slot, and the
scanner flags the `os` module either way.

## The problem

`torch.load()`, `pickle.load()` and `joblib.load()` execute code. A model downloaded from a public hub can
carry a `__reduce__` payload that runs the moment someone loads it. This is OWASP **LLM03 Supply Chain** and
MITRE ATLAS **AML.T0010 ML Supply Chain Compromise**.

This tool statically scans model artifacts **without ever loading them**. It lists every Python import the
pickle would perform and classifies each one as `dangerous`, `unknown`, or `safe`. It also validates
safetensors headers and pins artifacts with a SHA-256 manifest.

## How it works

| Layer | Technique |
|---|---|
| Opcode walk | `pickletools.genops` parses the stream without executing it. GLOBAL, INST and STACK_GLOBAL imports are resolved. For STACK_GLOBAL the walk models the stack and the memo (strings as strings, everything else as "not a string") and applies each opcode's stack effect, so decoy strings followed by POP, or a shifted memo index, do not change which names are read. Every pickle in a file is walked, not only the first. |
| Classification | A denylist covers `os`, `subprocess`, `builtins.eval/exec/getattr`, `socket`, `runpy`, `ctypes`, `marshal` and more. An allowlist covers ordinary PyTorch/NumPy rebuild functions. **Anything else is "unknown"** and goes to human review, so the default is to fail closed. A dangerous import outranks a parse error in the verdict. |
| Containers | PyTorch zip checkpoints (each `*.pkl` member is scanned; a zip with no `.pkl` member is an error, and bytes in front of a zip are scanned as a raw pickle), raw pickles under any extension (`.bin`, `.ckpt`, `.joblib` ...), and safetensors |
| safetensors | Validates header length (blocks memory-exhaustion headers), JSON, and tensor offset bounds, and catches pickles renamed to `.safetensors` |
| Integrity | `pin` / `verify` with a SHA-256 manifest detects swapped or tampered artifacts after review |
| Exit codes | `0` clean, `1` review/error (including a path that does not exist), `2` malicious, so it can gate a CI/CD or MLOps pipeline |

```mermaid
%%{init: {'theme':'neutral'}}%%
flowchart LR
    F[file or directory] --> D{container?}
    D -->|.safetensors| S[header length, JSON, offset bounds]
    D -->|zip| Z[each *.pkl member]
    D -->|anything else| P[raw pickle bytes]
    Z --> O[pickletools.genops opcode walk]
    P --> O
    O --> R[resolve GLOBAL / INST / STACK_GLOBAL with stack and memo tracking]
    R --> C{classify import}
    C -->|denylist| M[malicious, exit 2]
    C -->|not on either list| V[review, exit 1]
    C -->|allowlist| K[clean, exit 0]
    S -->|bad header| E[error, exit 1]
    S -->|valid| K
```

Module by module, with the sample set and the manifest flow: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Usage

```bash
python -m modelscan_lite scan    path/to/model_or_dir [--json]
python -m modelscan_lite pin     models/      # after review
python -m modelscan_lite verify  models/      # in deploy pipeline
python -m modelscan_lite samples samples/     # harmless sample set to try it on
python -m unittest -v
```

No dependencies. Tested on Python 3.10 and 3.12 in CI, with pickle protocols 0 to 5.

`verify` checks both the pinned hashes and the current set of supported model files. It reports `missing:`, `modified:` and `added:` paths and exits `2` when any problem is found. Non-model files and the manifest itself are excluded from added-file checks.

For example, after pinning a directory and adding a new `new.pkl`:

```text
added: new.pkl
1 problem(s)
```

## Results

Scan of the generated sample set, real output (2026-12-07, Python 3.13, Windows 11):

```
[MALICIOUS] samples\checkpoint.pt (zip/pytorch)
    dangerous os.getcwd  @ byte 71
[REVIEW   ] samples\custom_head.pkl (pickle)
    unknown   mylib.layers.CustomHead  @ byte 2
[CLEAN    ] samples\model.safetensors (safetensors)
[MALICIOUS] samples\pytorch_model.bin (pickle)
    dangerous os.getcwd  @ byte 50
[ERROR    ] samples\renamed.safetensors (safetensors)
    error     header length 8585922517832590376 exceeds file/limit
[CLEAN    ] samples\state_dict.pkl (pickle)

6 file(s) scanned
```

| sample | what it is | verdict | exit code alone |
|---|---|---|---|
| `checkpoint.pt` | PyTorch zip layout, protocol-2 `OrderedDict` state dict with an `os.getcwd` reduce | malicious | 2 |
| `pytorch_model.bin` | raw protocol-0 pickle under a `.bin` name | malicious | 2 |
| `custom_head.pkl` | imports `mylib.layers.CustomHead`, on neither list | review | 1 |
| `renamed.safetensors` | the `.bin` pickle renamed to `.safetensors` | error | 1 |
| `model.safetensors` | valid 8-byte F32 tensor | clean | 0 |
| `state_dict.pkl` | `OrderedDict` of floats only | clean | 0 |

`python -m unittest -v`: **27 tests, OK**. CI runs them on Python 3.10 and 3.12 and also
generates and scans the sample set, failing unless the scan exits 2.

## Tests

Malicious fixtures are **generated at test time**, and the payload is `os.getcwd`, which is harmless. No
weaponized file is committed, and the tests never unpickle anything. Cases covered: every pickle protocol,
hand-assembled protocol-0 streams, prefix-confusion (`builtins.set` vs `builtins.setattr`, a bug the tests
caught during development), PyTorch zip archives, disguised extensions, malformed streams, safetensors header
bombs and out-of-bounds offsets, manifest tampering, and the sample set's expected verdicts and exit codes.
Also covered: decoy strings popped before `STACK_GLOBAL`, a shifted memo index, a second pickle after a clean
one, bytes after the last pickle, a pickle with an empty zip appended, a zip with no `.pkl` member, and a
scan path that does not exist.

## Why this exists

A pickle-based checkpoint is a program, and the usual way to inspect it is to load it, which runs it. I wanted
a check that a pipeline can run on every downloaded `.bin`, `.pt` or `.ckpt` before any framework touches it,
with no dependencies to install on a locked-down build agent. And I wanted the default to be "a person looks
at it" for anything the tool doesn't recognise, because a denylist on its own only catches the payloads
someone already wrote down.

## How it compares

These are different tools for overlapping jobs. Use the column that matches where you are.

| | this repo | Protect AI `modelscan` | `picklescan` | Trail of Bits `fickling` | safetensors format | `torch.load(weights_only=True)` |
|---|---|---|---|---|---|---|
| Category | static scanner, stdlib only | static scanner | static scanner | pickle decompiler and analyzer | file format | restricted loader |
| Loads the model | no | no | no | no | no code path to run | yes, with an allowlisted unpickler |
| Formats | pickle, PyTorch zip, safetensors header | pickle, PyTorch, Keras H5, TensorFlow SavedModel (per its README) | pickle, PyTorch zip | pickle | n/a | PyTorch checkpoints |
| Unknown imports | fail closed to review | per its own severity rules | per its own lists | shown in decompiled output | n/a | rejected unless allowlisted |
| Hash pinning | yes (`pin` / `verify`) | no | no | no | no | no |
| Where it fits | CI gate with zero installs | broader format coverage | quick pickle checks | deep manual analysis of a suspicious file | the real fix when you control the producer | the real fix when you control the loader |

Hugging Face Hub also scans pickle files on upload and lists the detected imports on the file page, so for
models from the Hub you get a first pass before you download.

## When not to use it

- You control how the model is produced: export to **safetensors** and skip pickles entirely.
- You control the loader: `torch.load(weights_only=True)` (the default since PyTorch 2.6) removes the
  arbitrary-call path for plain checkpoints.
- Your models are Keras, TensorFlow SavedModel or ONNX: this tool does not parse them yet (see Next steps).
  A broader scanner such as `modelscan` covers more formats.
- You need to understand what a specific suspicious pickle does: decompile it with `fickling` instead.

## Limits

- A denylist can never be complete, which is why unknown imports fail closed to `review`.
- The scanner models the stack and memo but does not run the pickle VM. A payload that builds an import
  name at runtime (string operations, a call result) shows up as `?.?` (unknown) and goes to review; it is
  not resolved. `EXT` opcodes are reported as unknown for the same reason.
- "Fail closed" has edges. Bytes after the last complete pickle make the file an `error`, which means a
  legacy (pre zip format) `torch.save` file with raw tensor data after its pickles reports `error`, not
  `clean`. Inside a zip only members ending in `.pkl` are scanned. A directory that exists but holds no
  model files still exits 0 with "0 file(s) scanned".
- The scanner follows `pickletools`. A stream that `pickletools` and the real unpickler parse differently
  could still get past it; I have not fuzzed for that.
- Prefer **safetensors** and set `torch.load(weights_only=True)`. This tool is for the artifacts where you can't.
- The safetensors check validates structure only. It does not check that tensor values are sensible or that
  the file is the one you meant to download; use `pin` / `verify` for that.

## Next steps

- [ ] Keras `.h5` / `.keras` Lambda-layer detection
- [ ] ONNX custom-op and external-data path checks
- [ ] Sigstore / model-signing verification

## Contributing

Issues labelled [good first issue](https://github.com/Saivignesh-1177/model-supply-chain-scanner/labels/good%20first%20issue)
are small and self-contained. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and the rules for fixtures
(nothing weaponized, ever), and [SECURITY.md](SECURITY.md) for reporting a bypass privately.

## License

MIT

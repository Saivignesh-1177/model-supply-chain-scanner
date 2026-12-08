"""Static pickle analysis: list every import a pickle would perform, without unpickling.

Unpickling a file can call any importable function (that is what __reduce__ does), so loading an untrusted
model with torch.load / pickle.load / joblib.load amounts to remote code execution. We walk the opcode
stream with pickletools.genops, which only parses, and resolve GLOBAL / STACK_GLOBAL / INST targets.

STACK_GLOBAL takes its module and name from the stack, so the walk keeps a model of the stack and the memo:
strings are tracked as strings, everything else as "not a string". Each opcode's own stack effect (from
pickletools) is applied, which means POP, DUP, MARK and the memo opcodes cannot be used to make the scanner
read a different pair of strings than the unpickler would. If either operand is not a known string the
import is reported as "?.?" and goes to review.
"""
import io
import pickletools
from dataclasses import dataclass

# Module -> None means everything in it is dangerous. A set lists only the dangerous names.
DANGEROUS: dict[str, set[str] | None] = {
    "os": None, "posix": None, "nt": None, "subprocess": None, "pty": None, "socket": None,
    "shutil": None, "runpy": None, "webbrowser": None, "ctypes": None, "importlib": None,
    "multiprocessing": None, "asyncio": None, "sys": None, "code": None, "commands": None,
    "requests": None, "urllib": None, "http": None, "smtplib": None, "ftplib": None,
    "pickle": {"loads", "load", "Unpickler"}, "_pickle": {"loads", "load", "Unpickler"},
    "marshal": {"loads", "load"}, "types": {"CodeType", "FunctionType"},
    "builtins": {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr",
                 "globals", "locals", "breakpoint", "input"},
    "__builtin__": {"eval", "exec", "compile", "open", "__import__", "getattr", "execfile", "file"},
    "operator": {"attrgetter", "methodcaller"}, "functools": {"partial"},
    "torch.serialization": {"load"}, "numpy.testing._private.utils": {"runstring"},
    # Unpickles the bytes it is given, so whatever is inside is never seen by this scanner.
    "torch.storage": {"_load_from_bytes"},
}

# Expected in normal ML checkpoints. Anything outside this list or DANGEROUS is "unknown" and goes to review.
SAFE_REFS = (
    "collections.OrderedDict", "torch._utils._rebuild_tensor", "torch._utils._rebuild_tensor_v2",
    "torch._utils._rebuild_parameter",
    "torch.FloatStorage", "torch.HalfStorage", "torch.BFloat16Storage", "torch.LongStorage",
    "torch.IntStorage", "torch.ByteStorage", "torch.BoolStorage", "torch.DoubleStorage",
    "torch._tensor._rebuild_from_type_v2", "torch.Size",
    "torch.float", "torch.device", "numpy.core.multiarray._reconstruct", "numpy._core.multiarray._reconstruct",
    "numpy.ndarray", "numpy.dtype", "numpy.core.multiarray.scalar", "builtins.set", "builtins.frozenset",
    "builtins.slice", "builtins.complex", "builtins.bytearray", "_codecs.encode", "__builtin__.set",
)

STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "SHORT_BINSTRING",
              "BINSTRING", "STRING"}
PUT_OPS = {"BINPUT", "LONG_BINPUT", "PUT"}
GET_OPS = {"BINGET", "LONG_BINGET", "GET"}
EXT_OPS = {"EXT1", "EXT2", "EXT4"}

_MARK = object()    # stack marker pushed by MARK
_OTHER = None       # any stack value that is not a known string


@dataclass(frozen=True)
class Import:
    module: str
    name: str
    severity: str  # "dangerous" | "unknown" | "safe"
    offset: int

    @property
    def ref(self) -> str:
        return f"{self.module}.{self.name}"


def classify(module: str, name: str) -> str:
    # Check dangerous first, and use exact or dotted-prefix matches only.
    # A bare startswith would let "builtins.setattr" pass as "builtins.set".
    root = module.split(".")[0]
    for mod in (module, root):
        if mod in DANGEROUS:
            names = DANGEROUS[mod]
            if names is None or name.split(".")[0] in names:
                return "dangerous"
    ref = f"{module}.{name}"
    if any(ref == p or ref.startswith(p + ".") for p in SAFE_REFS):
        return "safe"
    return "unknown"


def _walk_one(fh, found: list[Import]) -> None:
    """Walk one pickle (up to and including its STOP) from fh and append its imports to found."""
    stack: list = []
    memo: dict[int, object] = {}

    def pop():
        return stack.pop() if stack else _OTHER

    def pop_to_mark() -> None:
        while stack:
            if stack.pop() is _MARK:
                return

    for op, arg, pos in pickletools.genops(fh):
        name = op.name
        if name in STRING_OPS:
            stack.append(arg if isinstance(arg, str) else arg.decode("latin-1"))
        elif name in PUT_OPS:
            memo[int(arg)] = stack[-1] if stack else _OTHER
        elif name == "MEMOIZE":
            # The unpickler numbers every memoized object, string or not.
            memo[len(memo)] = stack[-1] if stack else _OTHER
        elif name in GET_OPS:
            stack.append(memo.get(int(arg), _OTHER))
        elif name == "GLOBAL":
            module, _, attr = arg.partition(" ")
            found.append(Import(module, attr, classify(module, attr), pos))
            stack.append(_OTHER)
        elif name == "INST":
            module, _, attr = arg.partition(" ")
            found.append(Import(module, attr, classify(module, attr), pos))
            pop_to_mark()
            stack.append(_OTHER)
        elif name == "STACK_GLOBAL":
            attr, module = pop(), pop()
            if isinstance(module, str) and isinstance(attr, str):
                found.append(Import(module, attr, classify(module, attr), pos))
            else:
                found.append(Import("?", "?", "unknown", pos))
            stack.append(_OTHER)
        elif name in EXT_OPS:
            # Resolved through the copyreg extension registry of the loading process.
            found.append(Import("copyreg", f"extension {arg}", "unknown", pos))
            stack.append(_OTHER)
        elif name == "MARK":
            stack.append(_MARK)
        elif name == "DUP":
            stack.append(stack[-1] if stack else _OTHER)
        else:
            before = op.stack_before
            if pickletools.markobject in before:
                pop_to_mark()
                for _ in range(before.index(pickletools.markobject)):
                    pop()
            else:
                for _ in before:
                    pop()
            stack.extend(_OTHER for _ in op.stack_after)


def scan_pickle_stream(data: bytes) -> tuple[list[Import], str | None]:
    """Scan every pickle in data. Returns (imports, error).

    A file can hold several pickles back to back (the legacy torch.save layout does), so the walk restarts
    after each STOP until the data ends. The error is set when a stream is malformed or when bytes after
    the last complete pickle do not parse; the imports found up to that point are still returned.
    """
    found: list[Import] = []
    fh = io.BytesIO(data)
    done = 0
    while done == 0 or fh.tell() < len(data):
        start = fh.tell()
        try:
            _walk_one(fh, found)
        except Exception as exc:  # genops raises a mix of ValueError, KeyError, struct.error
            if done == 0:
                return found, f"malformed pickle stream: {exc}"
            return found, (f"{len(data) - start} byte(s) after pickle {done} are not a pickle stream "
                           f"and were not scanned: {exc}")
        done += 1
    return found, None


def scan_pickle_bytes(data: bytes) -> list[Import]:
    """Return every import the pickles in data would perform.

    If a stream is malformed, or bytes are left over that do not parse, we raise ValueError. We never guess.
    """
    found, error = scan_pickle_stream(data)
    if error:
        raise ValueError(error)
    return found

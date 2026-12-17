# Callback-record ownership: selector thunk family

Date: 2026-12-17

## Question

Do the ten raw Thumb-pointer occurrences of `0x08053225` in Flash prove that `0x08053224` is registered as the NDTP object's callback, or that those records are dispatched by `0x08032FD0`?

## Findings

### 1. The ten records have a 0x1C-byte stride

The records begin at:

`0x0805C624, 0x0805C640, 0x0805C65C, 0x0805C678, 0x0805C694, 0x0805C6B0, 0x0805C6CC, 0x0805C6E8, 0x0805C704, 0x0805C720`.

Each record begins with `0x08053225` at offset `+0x00`. Offset `+0x04` varies and includes:
- `0x0804B93F` (code entry `0x0804B93E`)
- `0x08043971` (code entry `0x08043970`)
- `0x0804B977` (code entry `0x0804B976`)
- `0x080439A7` (code entry `0x080439A6`)
- further pairs in the same family.

### 2. These records are not in the format consumed by dispatcher 0x08032FD0

Disassembly of `0x08032FD0` proves that it:
- stores the descriptor pointer passed in R0 at `0x2000000C`;
- reads the pointer at descriptor `+0x18` as a four-element pointer list;
- reads descriptor `+0x14` and branches to it if nonzero.

In the ten records above, `+0x14` contains even Flash data addresses such as `0x0805C320`, `0x0805C33C`, `0x0805C358`, and `0x0805C374`, not Thumb function pointers. The common `0x08053225` is at `+0x00`, which this dispatcher does not read. Therefore, the ten records cannot be identified as direct `0x08032FD0` descriptors with this layout.

### 3. The known global-object callback is different

Constructor `0x08051FD6` allocates the object referenced by global pointer `0x200148B4` and stores its incoming callback argument at object `+0x5C`. Its direct caller `0x0804A17E` passes Thumb pointer `0x0804FD5D` (entry `0x0804FD5C`). Dispatcher `0x080531DE` loads object `+0x5C` and calls it with BLX. Thus the known callback for this object instance is `0x0804FD5C`, not `0x08053224`.

### 4. The +0x04 handlers are selector-navigation helpers

The body at `0x0804B93E` increments `0x20002C51`, bounds it, then loads a 16-byte record from Flash table `0x0805C144` and updates pointer fields in RAM around `0x20002C80`. The body at `0x08043970` performs the corresponding decrement/zero-wrap and descriptor refresh. This is consistent with the +0x04 fields being navigation/update callbacks, but does not by itself prove who owns the ten-record family or when its +0x00 callback is invoked.

### 5. What remains unproven

- No live owner/constructor for the ten-record family has been identified.
- The raw pointer words alone do not prove that the records are reachable.
- The callsite/dispatch path that loads the +0x00 pointer and executes it remains to be established.
- The selector thunk `0x08053224` copies `0x20002C51` to NDTP selector `0x20014960` and tail-branches to `0x08032FD0`, but runtime ordering relative to the MSG builder remains unknown.

## Next analysis

1. Inspect indirect-call sites `0x08057A2E` and `0x08057C36` with their full owning-function contexts to determine whether either loads a callback from this record family.
2. Resolve PC-relative literal, ADR, MOVW/MOVT, and computed references to each record base; distinguish raw data references from code that actually dereferences the callback fields.
3. Trace the owner and runtime caller of `0x08053224`; only then decide whether this UI/configuration selector path can affect the NDTP MSG path during an incoming call.

## Safety / scope

Static analysis only. No runtime device snapshot is available. The original HEX is unchanged.


## NDTP callback table distinction after run №309

The actual NDTP callback registrar is `0x0804E714`, called with R2 table pointers `0x0805E1C0`, `0x0805E260`, and `0x0805E3B4`, and R3 counts 8, 10, and 4. These are 5-word records (stride 0x14); the +0x08 pointer is installed at NDTP object+0x5C0. This is distinct from the ten C624-family 7-word records containing `0x08053225`. The C624 family is not proven to belong to the NDTP object.

// Raw C source for the Stalker hot-path callout, compiled at runtime by
// Frida's CModule directly into the target process (no build-time
// toolchain of ours is involved -- Frida supplies its own C compiler
// inside the agent runtime). Kept in its own file, separate from
// stalker_tracer.js's orchestration logic, so the C and the JS that
// drives it are easy to read independently.
//
// Design constraint: this file does as little as possible. Stalker
// calls on_hit() once per instrumented instruction *execution*, which
// for a hot loop can be millions of times a second -- so the only work
// here is a plain array write, no allocation, no syscalls, no JS/V8
// crossing at all. Everything else (deciding which instructions get
// instrumented in the first place, reading the buffer back out,
// formatting a report) happens in JS, but only at block-compile time or
// on an explicit drain request -- both comparatively rare.
//
// The instrumented instruction's address is passed in as `user_data`
// (see stalker_tracer.js's makeTransform(), which supplies
// instruction.address to putCallout() explicitly) rather than read out
// of `ctx` here. Confirmed live on a real ARM64 device: reading a
// GumCpuContext field directly from CModule (ctx->pc) reliably crashed
// with an access violation inside Frida's own callout-dispatch code --
// most likely from putCallout() being called with only one argument
// (the callout, no accompanying data) rather than a struct-layout
// problem in the field access itself. Using user_data sidesteps the
// question entirely: it's a plain pointer-sized value Stalker passes
// through unmodified, not a struct this file has to assume the shape
// of, and it's also more precise -- it's unambiguously the address of
// the instruction being traced, not whatever the CPU context reports at
// the moment the callout fires.
export const NATIVE_TRACER_SOURCE = `
#include <gum/gumdefs.h>

#define RING_CAPACITY 8192

typedef struct _TraceRecord TraceRecord;

struct _TraceRecord
{
  guint64 seq;
  GumAddress address;
};

TraceRecord ring[RING_CAPACITY];
guint64 sequence = 0;

void
on_hit (GumCpuContext * ctx, gpointer user_data)
{
  guint64 slot = sequence % RING_CAPACITY;

  ring[slot].address = (GumAddress) user_data;
  ring[slot].seq = sequence;

  sequence++;
}
`;

// Must match the C struct above exactly: two 8-byte fields (guint64 seq,
// GumAddress address -- GumAddress is itself a 64-bit unsigned value
// regardless of target word size), naturally 8-byte aligned, no padding.
export const RING_CAPACITY = 8192;
export const RECORD_SIZE_BYTES = 16;

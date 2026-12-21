// Copyright 2026 the V8 project authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Flags: --allow-natives-syntax --maglev

// Regression test for a null LocalIsolate dereference during synchronous
// Maglev compilation from the runtime test intrinsic %BenchMaglev.
const v7 = new Float64Array(new ArrayBuffer(2642, {maxByteLength: 2642}));
function f() {
  for (const x of v7) {}
}
f();
f();
%BenchMaglev(f, 1);

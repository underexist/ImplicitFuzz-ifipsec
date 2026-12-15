#!/bin/sh
# Copy the ImplicitFuzz syzkaller overlay onto a checkout of
# github.com/google/syzkaller at d30566576f7a27c00eed678f3c2750c9b3c87473.
set -eu
if [ $# -ne 1 ]; then
  echo "usage: $0 /path/to/syzkaller" >&2
  exit 1
fi
SYZ=$1
OV=$(CDPATH= cd -- "$(dirname "$0")/../impl/overlay" && pwd)
cp "$OV/manager.go" "$SYZ/syz-manager/manager.go"
cp "$OV/fuzzer.go" "$SYZ/pkg/fuzzer/fuzzer.go"
cp "$OV/job.go" "$SYZ/pkg/fuzzer/job.go"
cp "$OV/corpus.go" "$SYZ/pkg/corpus/corpus.go"
cp "$OV/prio.go" "$SYZ/pkg/corpus/prio.go"
cp "$OV/minimize.go" "$SYZ/pkg/corpus/minimize.go"
cp "$OV/boost_test.go" "$SYZ/pkg/corpus/boost_test.go"
echo "overlay applied onto $SYZ"

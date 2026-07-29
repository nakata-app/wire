#!/bin/sh
test "$1" = "ingest" || exit 11
test "$2" = "--file" || exit 12
test "$3" = "-" || exit 13
test "$4" = "--ns" || exit 14
test "$5" = "sessions" || exit 15
test "$6" = "--meta" || exit 16
test "$#" = "7" || exit 17
/bin/cat > "$SVELKA_MEMORY_TEST_OUTPUT"

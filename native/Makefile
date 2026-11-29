# POSIX build for the AegisJ native root of trust (ITEM A).
# NOTE: this host is Windows-only; the command below was NOT runnable here and is
# documented as BLOCKED in docs/reports/ITEM-A.md with the exact error output.
#
# Usage:
#   JAVA_HOME=/path/to/jdk make -C native
# Produces native/libaegisj.so.

JAVA_HOME ?= /usr/lib/jvm/default-java
JNI_INC   = -I$(JAVA_HOME)/include -I$(JAVA_HOME)/include/linux
CC       ?= gcc
CFLAGS   ?= -O2 -std=c11 -fPIC -Wall -Wextra
LDFLAGS  ?= -shared

.PHONY: all clean

all: libaegisj.so

libaegisj.so: aegisj_native.c
	$(CC) $(CFLAGS) $(JNI_INC) $(LDFLAGS) -o $@ $<

clean:
	rm -f libaegisj.so build/aegisj.dll

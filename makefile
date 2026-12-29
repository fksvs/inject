CC = gcc
CFLAGS = -Wall -Wextra -Werror -Wpedantic
OPTFLAGS = -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong

# Track included headers, so that changing one rebuilds what uses it
CPPFLAGS += -MMD -MP

# Debug build flags
DEBUG_FLAGS = -g -O0

# Installation paths
PREFIX = /usr/local
BINDIR = $(PREFIX)/bin

SOURCES = $(wildcard src/*.c)
OBJECTS = $(SOURCES:.c=.o)
DEPENDS = $(SOURCES:.c=.d)
TARGET = inject

# Default target
$(TARGET) : $(OBJECTS)
	$(CC) $(CFLAGS) $(OPTFLAGS) -o $@ $^

%.o : %.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(OPTFLAGS) -c -o $@ $<

# Debug build
debug: OPTFLAGS = $(DEBUG_FLAGS)
debug: clean $(TARGET)

# Install target
install: $(TARGET)
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 $(TARGET) $(DESTDIR)$(BINDIR)

# Uninstall target
uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(TARGET)

# Run the tests (needs python3 and unprivileged user namespaces, not root)
test: $(TARGET)
	python3 tests/test_inject.py

.PHONY: clean debug install uninstall test
clean:
	rm -f $(TARGET) $(OBJECTS) $(DEPENDS)

-include $(DEPENDS)

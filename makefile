CC = gcc
CFLAGS = -Wall -Wextra -Werror -Wpedantic

# Track included headers, so that changing one rebuilds what uses it
CPPFLAGS += -MMD -MP

# Debug build flags
DEBUG_FLAGS = -g -O0 -DDEBUG

# Installation paths
PREFIX = /usr/local
BINDIR = $(PREFIX)/bin

SOURCES = $(wildcard src/*.c)
OBJECTS = $(SOURCES:.c=.o)
DEPENDS = $(SOURCES:.c=.d)
TARGET = inject

# Default target
$(TARGET) : $(OBJECTS)
	$(CC) $(CFLAGS) -o $@ $^

# Debug build
debug: CFLAGS += $(DEBUG_FLAGS)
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

CC = gcc
CFLAGS = -O3 -std=c99 -Wall -Wextra -Werror -fPIC
all: build/libguardrail.so
build/libguardrail.so: src/scanner.c include/guardrail.h
	mkdir -p build
	$(CC) $(CFLAGS) -shared -Iinclude src/scanner.c -o $@
# Memory checks. They need a compiler with the address checker, such as GCC on Linux.
memory: src/scanner.c tests/memory_check.c include/guardrail.h
	mkdir -p build
	$(CC) -g -O1 -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined \
		-fno-sanitize-recover=all -Iinclude src/scanner.c tests/memory_check.c -o build/memory_check
	build/memory_check
test:
	python -m pytest -q

#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include "error.h"

void err_exit(const char *format, ...)
{
	va_list args;

	fprintf(stderr, "[ERROR] ");
	va_start(args, format);
	vfprintf(stderr, format, args);
	va_end(args);
	fprintf(stderr, "\n");

	exit(EXIT_FAILURE);
}

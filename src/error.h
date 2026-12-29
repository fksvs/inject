#ifndef ERROR_H
#define ERROR_H

/* Print a message and exit with a failure status */
void err_exit(const char *format, ...)
	__attribute__((format(printf, 1, 2), noreturn));

#endif

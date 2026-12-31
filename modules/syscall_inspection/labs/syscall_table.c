/* Educational user-space function-pointer table. No kernel access. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

typedef int (*handler_t)(int);

static int add_one(int value) { return value + 1; }
static int double_value(int value) { return value * 2; }
static int square_value(int value) { return value * value; }

struct service {
    const char *name;
    handler_t handler;
};

static const struct service table[] = {
    [0] = {"add_one", add_one},
    [1] = {"double", double_value},
    [3] = {"square", square_value},
};

int main(int argc, char **argv)
{
    char *end;
    long number;
    const int input = 7;
    const size_t count = sizeof(table) / sizeof(table[0]);

    if (argc != 2) {
        fprintf(stderr, "Usage: %s SERVICE_NUMBER\n", argv[0]);
        return 2;
    }

    errno = 0;
    number = strtol(argv[1], &end, 10);
    if (errno != 0 || end == argv[1] || *end != '\0' ||
        number < 0 || (unsigned long)number >= count ||
        table[number].handler == NULL) {
        fprintf(stderr, "Unsupported toy service number\n");
        return 2;
    }

    printf("number=%ld handler=%s input=%d result=%d\n",
           number, table[number].name, input, table[number].handler(input));
    return 0;
}

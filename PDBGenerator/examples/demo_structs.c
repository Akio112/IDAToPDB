/* Эталон для контракта v2: структуры, union, enum, const struct.
   Каждый тип где-то используется, иначе компилятор не запишет его в PDB. */

struct Point { int x; int y; };

struct Node {                       /* вложенная структура, указатель на себя */
    struct Point pos;
    int *data;
    struct Node *next;
};

union Number { int i; long long q; };

struct Flags {                      /* битовые поля */
    unsigned a : 3;
    unsigned b : 5;
    unsigned c;
};

enum Color { RED, GREEN = 5, BLUE };

struct Opaque;                      /* известно только имя */

struct Wrap {                       /* union и struct без собственного имени типа, но с именем поля */
    union { int lo; float f; } u;
    struct { int a; int b; } inner;
};

struct Point g_point = {1, 2};
struct Node g_node;
union Number g_number;
struct Flags g_flags = {1, 2, 3};
enum Color g_color = GREEN;
struct Wrap g_wrap;
const struct Point g_const_point = {3, 4};
const struct Point *g_pcp = &g_point;   /* указатель на const struct */
struct Opaque *g_opaque;                /* указатель на неполный тип */

struct Point make_point(int x, int y) { struct Point p = {x, y}; return p; }

int sum_point(struct Point p) { return p.x + p.y; }

int color_value(enum Color c) { return (int)c; }

int opaque_is_null(struct Opaque *p) { return p == 0; }   /* неполный тип в сигнатуре */

int main(void) {
    struct Point p = make_point(g_pcp->x, g_const_point.y);
    return sum_point(p) + color_value(g_color) + (int)g_number.i + (int)g_flags.c + g_wrap.inner.a + g_wrap.u.lo + opaque_is_null(g_opaque);
}

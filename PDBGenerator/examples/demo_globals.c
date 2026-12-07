/* Тест глобальных переменных: функции как в demo.c плюс глобальные переменные трёх видов. */
int g_counter = 5;                 /* int,         секция .data */
const char *g_name = "pdbgen";     /* const char*, секция .data */
int g_table[4] = {1, 2, 3, 4};     /* int[4],      секция .data */

int my_add(int a, int b) { return a + b; }

int my_multiply(int a, int b) { return a * b; }

int my_check_password(const char *s) {
    const char *p = "secret";
    while (*p && *s == *p) { ++p; ++s; }
    return *p == 0 && *s == 0;
}

int main(void) {
    int x = my_add(g_counter, g_table[2]);
    int y = my_multiply(x, 4);
    return my_check_password(g_name) ? y : 0;
}

#include "lockscope.h"
#include <assert.h>
#include <stdio.h>
#include <stddef.h>

int main(void) {
    assert(sizeof(ls_event) <= 248);
    assert(LOCKSCOPE_SCHEMA_VERSION == 1);
    assert(LS_LOCK_NONE == 0);
    assert(LS_LOCK_SHARED == 1);
    assert(LS_LOCK_RESERVED == 2);
    assert(LS_LOCK_PENDING == 3);
    assert(LS_LOCK_EXCLUSIVE == 4);
    assert(LS_CTX_N == 0 && LS_CTX_M == 1 && LS_CTX_S == 2 && LS_CTX_E == 3);
    printf("t_contract OK: sizeof(ls_event)=%zu (<=248)\n", sizeof(ls_event));
    return 0;
}

#include "mbedtls/error.h"
#include <stdio.h>
int main(void){char b[1024];for(int i=1;i<0x8000;i++){mbedtls_strerror(-i,b,sizeof b);printf("%d\t",i);for(char*p=b;*p;p++)putchar(*p=='\n'?' ':*p);putchar('\n');}}

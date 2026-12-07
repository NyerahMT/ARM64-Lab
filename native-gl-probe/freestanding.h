#ifndef GL_FREESTANDING_H
#define GL_FREESTANDING_H
#include <stdint.h>
#include <stddef.h>
#ifndef NULL
#define NULL ((void*)0)
#endif
extern int printf(const char*,...);
extern int snprintf(char*,size_t,const char*,...);
extern int setenv(const char*,const char*,int);
extern int abs(int);
extern char *strstr(const char*,const char*);
extern void *memcpy(void*,const void*,size_t);
extern void *memset(void*,int,size_t);
#endif

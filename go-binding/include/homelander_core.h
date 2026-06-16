#pragma once

#include <stdint.h>

uint32_t homelander_core_version(void);
char *homelander_core_call(const char *input);
void homelander_core_free(char *ptr);


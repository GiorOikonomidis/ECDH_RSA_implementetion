#ifndef RSA_KEYGEN_H
#define RSA_KEYGEN_H

#include <gmp.h>

// Function to generate an RSA key and store the values in ret_val array (n, e, d)
void Generate_Key(mpz_t ned_arr[], int key_length);  // Declaration

#endif // RSA_KEYGEN_H

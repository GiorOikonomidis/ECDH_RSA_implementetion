// rsa_enc_dec.h
#ifndef RSA_ENC_DEC_H
#define RSA_ENC_DEC_H

#include <gmp.h>

void encode(char input_name[] ,char output_name[] ,char keys_name[]);
void decode(char input_name[] ,char output_name[] ,char keys_name[]);
void Read_Key(mpz_t n, mpz_t d, char keys_name[]);

#endif // RSA_ENC_DEC_H

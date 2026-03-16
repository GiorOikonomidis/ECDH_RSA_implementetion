#include <stdio.h>
#include <gmp.h>
#include <stdbool.h>
#include <time.h>
#include <string.h>
#include <stdlib.h>
#include "rsa_enc_dec.h"

#define MAX_KEY_SIZE 50000   // Size of the buffer that will read the keys from the files


//This function reads the data from a
//file and encrypts them using one of the generated keys. Then, it stores the ciphertext
//in an output file.
void encode(char input_name[] ,char output_name[] ,char keys_name[]) {

    mpz_t n, d;
    mpz_init(n);  // Initialize n
    mpz_init(d);  // Initialize d
    Read_Key(n, d, keys_name);	// Read public key: (n, d);

    //gmp_printf("In encode: n = %Zd\n", n); // TEST=OK
    //gmp_printf("In encode: d = %Zd\n", d); // TEST=OK

    // plaintext -> File where original message is located
    FILE *message_file = fopen(input_name, "r");
    if (message_file == NULL) {
        fprintf(stderr, "[ERROR] Could not open input txt.\n");
        return;
    }

    fseek(message_file, 0, SEEK_END);
    long message_size = ftell(message_file);
    fseek(message_file, 0, SEEK_SET);

    char *message = malloc(message_size + 1);   // Allocate memory for the message (+1 for \0)
    if (message == NULL) {
        fprintf(stderr, "[ERROR] Memory allocation for message failed.\n");
        fclose(message_file);
        return;
    }

    if(message_size != fread(message, 1, message_size, message_file)){
        fprintf(stderr, "[ERROR] fread failed.\n");
    }
    message[message_size] = '\0';
    fclose(message_file);


    // Convert text to  ASCII numbers (string)
    mpz_t M;
    mpz_init(M);
    char *ascii = malloc(4*message_size + 1); // For the ASCII number
    ascii[0] = '\0';  // Initialize an empty string

    for(int i =0; i < message_size; i++) {
        char ascii_val[5];  // Buffer for each ASCII value
        snprintf(ascii_val, sizeof(ascii_val), "%03d", (int)message[i]);
        strcat(ascii, ascii_val);  // Append ASCII value as string
    }

    //printf("Resulting ASCII string for %d: %s\n", key_length, ascii);   // TEST(print ASCII message)=OK

    mpz_set_str(M, ascii, 10);  // Convert the ASCII string to a gmp number

    // Encode the ASCII string
    mpz_t C;
    mpz_init(C);


    if (mpz_cmp(M, n) >= 0) {
        fprintf(stderr, "[ERROR] Message size exceeds modulus size.\n");
        return;
    }



    mpz_powm(C, M, d, n);   // C = M^d mod n

    

    // cypheredMessage -> File where cyphered message is saved
    FILE *cypher_file = fopen(output_name, "w");
    if (cypher_file == NULL) {
        fprintf(stderr, "[ERROR] Could not open outpout text.\n");
        // Free resources
        free(message);
        free(ascii);
        mpz_clear(n);
        mpz_clear(d);
        mpz_clear(M);
        mpz_clear(C);
        return;
    }

    gmp_fprintf(cypher_file,"%Zd", C);    // TEST(print encrypted message C)=OK

    fclose(cypher_file);

    // Free resources
    free(message);
    free(ascii);
    mpz_clear(n);
    mpz_clear(M);
    mpz_clear(C);
}


void decode(char input_name[] ,char output_name[] ,char keys_name[]) {

    mpz_t n, e, C, M;  // Variables for modulus, private exponent, ciphertext, and plaintext
    mpz_init(n);
    mpz_init(e);
    mpz_init(C);
    mpz_init(M);

    // Read the private key from the file
    Read_Key(n, e, keys_name);  // Read public key: (n, d);

    //gmp_printf("In decode: n = %Zd\n", n);  // TEST=OK
    //gmp_printf("In decode: e = %Zd\n", e);  // TEST=OK

    // cypheredMessage-> File that contains the cyphered message that we will decypher
    FILE *cypher_file = fopen(input_name, "r");
    if (cypher_file == NULL) {
        fprintf(stderr, "[ERROR] Could not open input text.\n");
        return;
    }

    // Read the ciphertext
    if (gmp_fscanf(cypher_file, "%Zd", C) != 1) {
        fprintf(stderr, "[ERROR] Failed to read the encrypted message.\n");
        fclose(cypher_file);
        return;
    }

    fclose(cypher_file);  // Close the file after reading

    // Decrypt the ciphertext: M = C^d mod n
    mpz_powm(M, C, e, n);  // M = C^e mod n

    // Convert the decrypted number back to ASCII string
    char *ascii = mpz_get_str(NULL, 10, M);  // Convert mpz_t to string in base 10


    // Ensure the ASCII string has a length that is a multiple of 3 by padding zeros if needed
    size_t ascii_len = strlen(ascii);
    size_t padding = (3 - (ascii_len % 3)) % 3;  // Calculate how many zeros to add (0, 1, or 2)
    char *padded_ascii = malloc(ascii_len + padding + 1);

    if (padded_ascii == NULL) {
       fprintf(stderr, "[ERROR] Memory allocation failed for padded ASCII string.\n");
        free(ascii);
       return;
    }

    // Prepend leading zeros to make the length a multiple of 3
    for (size_t i = 0; i < padding; i++) {
        padded_ascii[i] = '0';
    }
    strcpy(padded_ascii + padding, ascii);  // Copy the original ASCII string after the padding
    padded_ascii[ascii_len + padding] = '\0';

    // Convert the ASCII string back to the original message
    size_t padded_len = strlen(padded_ascii);
    char *original_message = malloc(padded_len / 3 + 1);  // Each ASCII code is up to 3 digits long

    if (original_message == NULL) {
        fprintf(stderr, "[ERROR] Memory allocation for original message failed.\n");
        free(ascii);
        free(padded_ascii);
        return;
    }

    for (size_t i = 0; i < padded_len; i += 3) {
        char chunk[4];
        strncpy(chunk, &padded_ascii[i], 3);
        chunk[3] = '\0';
        original_message[i / 3] = (char)atoi(chunk);  // Convert 3-digit chunk to character
    }
    original_message[padded_len / 3] = '\0';

    //printf("Decrypted original message for %d: %s\n", key_length, original_message);

    // decryptedMessage-> File where we save the decrypted message
    FILE *output_file = fopen(output_name, "w");
    if (output_file == NULL) {
      fprintf(stderr, "[ERROR] Could not open output text.\n");
      free(ascii);
      free(padded_ascii);
      free(original_message);
      return;
    }

    fprintf(output_file, "%s", original_message);
    fclose(output_file);  // Close the output file

    // Clean up
    free(ascii);
    free(padded_ascii);
    free(original_message);

    }

void Read_Key(mpz_t n, mpz_t x, char keys_name[]){	// Parameters: n, x(d or e), (Pointer to file)
    FILE *file = fopen(keys_name, "r");
    if (file == NULL) {	// If an error occurs during opening
        fprintf(stderr, "[ERROR] key file couldnt be open\n");
        return;
    }

    char line[MAX_KEY_SIZE];    // Buffer to hold the line read from the file(MAX_KEY_SIZE ensures that the buffer has enough space to read keys of 4096 bits)
    
    if (fgets(line, sizeof(line), file) != NULL) {
        // Use strtok to rocover n and d from the file (as strings)
        char *n_str = strtok(line, ",");
        char *x_str = strtok(NULL, ",");
        
        if (n_str && x_str) {
            if (mpz_set_str(n, n_str, 10) == 0){    // Transform the n string to a number with base 10
                //printf("Key n read succesfully!\n");
            } else {
                printf("Key n NOT read correctly!\n");
            }
            
            if (mpz_set_str(x, x_str, 10) == 0){    // Transform the d string to a number with base 10
                //printf("Key x(d or e) read succesfully!\n");
            } else {
                printf("Key x(d or e) NOT read correctly!\n");
            }

            //gmp_printf("Read n: %Zd\n", n); // Output read n  TEST(Read n from file)=OK
            //gmp_printf("Read d: %Zd\n", d); // Output read d  TEST(Read d from file)=OK
        } else {
            fprintf(stderr, "[ERROR] Failed to parse n and d from the file\n");
        }
    }
    fclose(file);
}
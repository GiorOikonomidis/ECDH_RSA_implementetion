#include <stdio.h>
#include <gmp.h>
#include <stdbool.h>
#include <time.h>
#include <string.h>
#include "rsa_key_gener.h"
#include <stdlib.h>

#define NUMBER_PRIME_REPS 25

bool Calc_e(mpz_t e , mpz_t lambda_n){
	mpz_set_ui(e, 2);
	mpz_t gcd ;
	mpz_init(gcd);
	//means e is less than the lambda e is in [2 , lambda_n] 
	while(mpz_cmp(e , lambda_n) < 0){
		//we skip 1 because we start from 2	
		mpz_nextprime(e , e);	
		//returns non zero if lambda_n divides excactly the e => mod = 0
		if(0 != mpz_divisible_p(e , lambda_n)){
			continue ;
		}
		mpz_gcd(gcd , e , lambda_n);
		//means gcd is equal to 1 
		if(0 == mpz_cmp_ui(gcd , 1)){
			return true;
		}
	}
	return false;
}

/**
	ret_val[0] --> n 
	ret_val[1] --> e 
	ret_val[2] --> d 
*/

void DF_key_Exc(mpz_t ret_val[] , mpz_t p , mpz_t q , int key_length ){
	// Check if the number is prime
	if( 0 == mpz_probab_prime_p( p , NUMBER_PRIME_REPS )){
		fprintf(stderr, "\n[ERROR] p number isn't prime\n");
		return ;
	}if( 0 == mpz_probab_prime_p( q , NUMBER_PRIME_REPS )){
		fprintf(stderr, "\n[ERROR] q number isn't prime\n");
		return ;
	}

	//only intermediate results will be initialized here
	mpz_t lambda_n , left_mul , right_mul ;
	mpz_inits(lambda_n , left_mul , right_mul , NULL);

	// Calculate n
	mpz_mul(ret_val[0] ,p ,q);	// ret_val[0] = n = p*q
	//gmp_printf("n (p * q): %Zd\n", ret_val[0]);	//TEST = OK

	mpz_sub_ui(left_mul , p , 1);
	mpz_sub_ui(right_mul , q , 1);
	mpz_mul(lambda_n , left_mul , right_mul);

	//gmp_printf("lambda_n ((p-1) * (q-1)): %Zd\n", lambda_n);//TEST = OK

	// Calculate e
	if(!Calc_e(ret_val[1] , lambda_n)){
		fprintf(stderr, "\n[ERROR] couldnt find e compatable\n");
		return ;
	}

	// Calculate d, if the invert exists the return value ll be non zero
	if(0 == mpz_invert(ret_val[2] ,ret_val[1] ,lambda_n)){
		fprintf(stderr, "\n[ERROR] inverse modulo doesnt exist\n");
		return ;
	}
}

// Write Public Key -> (n, d) and Private Key -> (n, e), into specified files
void Write_to_file (mpz_t ret_val[] , int key_length ){
	//gmp_printf("n (p * q): %Zd\n", ret_val[0]);	//TEST = OK
	
	//calculate the wanted size to convert int to char
	size_t len = snprintf(NULL, 0, "%d", key_length);

	char* priv_file = (char*)malloc( strlen(".key") + len + strlen("private_") + 1);	// e.g. private_1024.key
	char* public_file = (char*)malloc( strlen(".key") + len + strlen("public_") + 1);	// e.g. public_1024.key
	
	sprintf(priv_file, "private_%d.key", key_length);
    sprintf(public_file, "public_%d.key", key_length);

    // Adjusting private file
	FILE *Out_privfile = fopen(priv_file,"w");	// Open the private file for writing
	if(Out_privfile == NULL){	// If an error occurs during opening
		fprintf(stderr, "\n[ERROR] outpout_file couldnt be open\n");
		return ;
	}

	gmp_fprintf(Out_privfile, "%Zd,%Zd", ret_val[0], ret_val[1]);	// Write the Private Key combination: (n, e)
	fclose(Out_privfile);	// Close private file

	// Adjusting public file
	FILE *Out_pubfile = fopen(public_file,"w");	// Open the public file for writing
	if(Out_pubfile == NULL){	// If an error occurs during opening
		fprintf(stderr, "\n[ERROR] outpout_file couldnt be open\n");
		return ;
	}
	
	gmp_fprintf(Out_pubfile,"%Zd,%Zd",ret_val[0], ret_val[2]);	// Write the Public Key combination: (n, d)
	fclose(Out_pubfile);
	
	free(priv_file);
	free(public_file);
}


void Generate_Prime(mpz_t ptr , int key_length , gmp_randstate_t state){
    // Generate first prime p with p_bits
    mpz_urandomb(ptr, state, key_length/2);  // Generate a uniformly distributed random integer in the range 0 to 2 sup n − 1, inclusive, with p_bits bits.
    mpz_nextprime(ptr, ptr);  // Find the next prime after the random_num
}

/**
	ret_val[0] --> n 
	ret_val[1] --> e 
	ret_val[2] --> d 
*/
void Generate_Key(mpz_t ret_val[] , int key_length){
	mpz_t p , q ;
	mpz_inits(p , q ,NULL);

	gmp_randstate_t state;
    // Random State Initialization
    gmp_randinit_mt(state);
    // Random State
    gmp_randseed_ui(state, time(NULL));	// Current time is used as a seed for randomness. Since we don't need to seed that often, the time will fit fine. In case that we 
                                        // wanted to seed all the time, we would use /dev/random.

	Generate_Prime(p , key_length, state); 
	Generate_Prime(q, key_length, state);
		
	DF_key_Exc(ret_val , p, q , key_length);

	Write_to_file(ret_val ,key_length);

    gmp_randclear(state);
	mpz_clears(p ,q , NULL);
}
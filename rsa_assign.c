#include <stdio.h>
#include <gmp.h>
#include <stdbool.h>
#include <unistd.h>  // For getopt
#include <stdlib.h>  // For atoi
#include <time.h>
#include "rsa_key_gener.h"
#include "rsa_enc_dec.h"
#include <string.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <bits/getopt_core.h>


#define SIZE_OF_NED_ARRAY 3

/**
	ned_arr[0] --> n 
	ned_arr[1] --> e 
	ned_arr[2] --> d 
*/
// Function to calculate elapsed time in seconds
double elapsed_time(struct timeval start, struct timeval end) {
    return (end.tv_sec - start.tv_sec) + (end.tv_usec - start.tv_usec) / 1000000.0;
}

void Print_Help() {
    fprintf(stderr,
        "\nOptions:\n"
        "-i path    Path to the input file\n"
        "-o path    Path to the output file\n"
        "-k path    Path to the key file\n"
        "-g length  Perform RSA key-pair generation given a key length \"length\"\n"
        "-d         Decrypt input and store results to output.\n"
        "-e         Encrypt input and store results to output.\n"
        "-a         Compare the performance of RSA encryption and decryption with three different\n"
        "           key lengths (1024, 2048, 4096) in terms of computational time.\n"
        "-h         This help message\n"
    );
}


int main (int argc , char** argv ){

	//those should be random
	mpz_t ned_arr[SIZE_OF_NED_ARRAY];

	for(int i=0; i<SIZE_OF_NED_ARRAY ;i++){
		mpz_init(ned_arr[i]);
	}

	int c;
	char* input_name = "plaintext.txt";
	char* out_name = "outpout.txt";
	char* perf_name;
	char* keys_name;
	char* buffer_file = "bufferfile.txt";
	int length_arg = -1;
	/*
	0 <- The tool will generate a public and a private key given a length “length” and store
		  them in the files public_length.key and private_length.key respectively
	1 <- Decrypt input and store results to output
	2 <- Encrypt input and store results to output.
	3 <- Compare the performance of RSA encryption and decryption with three
		 key lengths (1024, 2048, 4096 key lengths) 
	*/
	int function = 0;

	// The getopt() function is a builtin function in C and is used to parse command line arguments.
	while((c = getopt(argc,argv,"i:o:k:g:a:deah")) != -1){
		switch(c){
			case 'i' :
				input_name = optarg;
				break;
			case 'o' :
				out_name = optarg;
				break;
			case 'k' :
				keys_name = optarg;
				break;
			case 'g' :
				length_arg = atoi(optarg);
				break;
			case 'd' :
				function =  1;
				break;
			case 'e' :
				function =  2;
				break;
			case 'a' :
				perf_name = optarg;
				function =  3;
				break;				
			case 'h':
				Print_Help();
				break;
			default:
				Print_Help();
				return -1;		
		}
	}

	switch(function){
			case 0 :
				Generate_Key(ned_arr,length_arg);
				break;
			case 1 :
				//Generate_Key(ned_arr,length_arg);
				decode(input_name,out_name,keys_name);
				break;
			case 2 :
				//Generate_Key(ned_arr,length_arg);
				encode(input_name,out_name,keys_name);
				break;
			case 3 :
				int key_length[3] = {1024 , 2048 , 4096} ;
				int key_array_len = sizeof(key_length)/sizeof(int) ;

				//open the outpout file 
				FILE *performance_file = fopen(perf_name, "w");
    			if (performance_file == NULL) {
        			fprintf(stderr, "[ERROR] Could not open performance text.\n");
		        return -1;
    			}




    			struct timeval start_time, end_time;
            	struct rusage usage_before, usage_after;

				for(int i=0; i<key_array_len ; i++){
					fprintf(performance_file , "Key Length: %d \n" , key_length[i]);
					size_t len = snprintf(NULL, 0, "%d", key_length[i]);
					//key files to use
					char* priv_file = (char*)malloc( strlen(".key") + len + strlen("private_") + 1);	// e.g. private_1024.key
					char* public_file = (char*)malloc( strlen(".key") + len + strlen("public_") + 1);	// e.g. public_1024.key
					sprintf(priv_file, "private_%d.key", key_length[i]);
    				sprintf(public_file, "public_%d.key", key_length[i]);
    				//encode input->out_name , decode outout->buffer
    				Generate_Key(ned_arr,key_length[i]);

    				/*
						we will get the a stamp of the memory before and after enc and dec
						this way by subtractive them we can find the max peak of memory and the amount
						needed .
    				*/
    				
            		//encryption with pub key
            		gettimeofday(&start_time, NULL);  
            		getrusage(RUSAGE_SELF, &usage_before); 

            		encode(input_name, out_name, public_file);  

		            gettimeofday(&end_time, NULL); 
		            getrusage(RUSAGE_SELF, &usage_after);  

		            double enc_time = elapsed_time(start_time, end_time);  
		            //calculate memory and convert from kb to bytes
		            long peak_memory_enc = (usage_after.ru_maxrss - usage_before.ru_maxrss) * 1024;

		            fprintf(performance_file, "Encryption Time: %.6f seconds\n", enc_time);
		            fprintf(performance_file, "Peak Memory Usage (Encryption): %ld bytes\n", peak_memory_enc);


		            //decryption with private key
		            gettimeofday(&start_time, NULL);  
            		getrusage(RUSAGE_SELF, &usage_before);  

		            decode(out_name, buffer_file, priv_file);  

		            gettimeofday(&end_time, NULL);  
		            getrusage(RUSAGE_SELF, &usage_after);  

		            double dec_time = elapsed_time(start_time, end_time);  
		            long peak_memory_dec = (usage_after.ru_maxrss - usage_before.ru_maxrss) * 1024;


		            fprintf(performance_file, "Decryption Time: %.6f seconds\n", dec_time);
            		fprintf(performance_file, "Peak Memory Usage (Decryption): %ld bytes\n\n", peak_memory_dec);

            		

    				free(priv_file);
    				free(public_file);
				}

				fclose(performance_file);

				break;

			default:
				return -1;		
		}


	// Clear the variables
    for(int i=0; i<SIZE_OF_NED_ARRAY ;i++){
		mpz_clear(ned_arr[i]);
	}
	
}
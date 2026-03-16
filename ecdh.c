
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h> 
#include <sodium.h>
#include <string.h>
#include <bits/getopt_core.h>




/*
	inputs[0]->alice_privatekey,
	inputs[1]->bob_privatekey,
	inputs[2]->alice_publickey,
	inputs[3]->bob_publickey,
	inputs[4]->shared_secret_Alice,
	inputs[5]->shared_secret_Bob


*/
//REVERSE LOOPING TO PRINT FROM MSB TO LSB
void Write_to_file (char* outpout_file , unsigned char* inputs[] ){
	FILE *Out_file = fopen(outpout_file,"w");
	if(Out_file == NULL){
		fprintf(stderr, "\n[ERROR] outpout_file couldnt be open\n");
		return ;
	}
	
	fprintf(Out_file,"\nAlice public key :\n");
    for (size_t i = 1; i <= crypto_scalarmult_BYTES; i++) {
        fprintf(Out_file,"%02x", inputs[2][crypto_scalarmult_BYTES-i]);
    }

    fprintf(Out_file,"\nBob public key :\n");
    for (size_t i = 1; i <= crypto_scalarmult_BYTES; i++) {
        fprintf(Out_file,"%02x", inputs[3][crypto_scalarmult_BYTES-i]);
    }


    fprintf(Out_file,"\nShared Secret (Alice) :\n");
    for (size_t i = 1; i <= crypto_scalarmult_BYTES; i++) {
        fprintf(Out_file,"%02x", inputs[4][crypto_scalarmult_BYTES-i]);
    }

    
	fprintf(Out_file,"\nShared Secret (Bob) :\n");
    for (size_t i = 1 ; i <= crypto_scalarmult_BYTES; i++) {
        fprintf(Out_file,"%02x", inputs[5][crypto_scalarmult_BYTES-i]);
    }
    

    int match = 0 ;

    for (size_t i = 0; i < crypto_scalarmult_BYTES; i++) {
        if(inputs[4][i]!=inputs[5][i]){
        	fprintf(Out_file,"\nshared_secrets dont match\n");
        	match = 1;
        	break;
        }
    }

    if(match == 0){
    	fprintf(Out_file,"\nshared_secrets match\n");
    }
	fclose(Out_file);
}



void Print_Help(){
	fprintf(stderr, 
		"Usage: ecdh_assign [options]\n"
        "Options:\n"
        "  -o <filename>     Specify output filename\n"
        "  -a <private_key>  Specify private key for party A\n"
        "  -b <private_key>  Specify private key for party B\n"
        "  -h                Display this help message\n"
        "\n"
    );
}


//lsodium to link it
int main (int argc , char** argv){
	
	if(sodium_init() == -1){
		return -1;
	}

	unsigned long int alicia_private_key = 0;
	unsigned long int bob_private_key = 0;

	unsigned char alice_publickey[crypto_box_PUBLICKEYBYTES];
	unsigned char alice_privatekey[crypto_box_SECRETKEYBYTES];
	
	unsigned char bob_publickey[crypto_box_PUBLICKEYBYTES];
	unsigned char bob_privatekey[crypto_box_SECRETKEYBYTES];

    unsigned char shared_secret_Alice[crypto_scalarmult_BYTES];
    unsigned char shared_secret_Bob[crypto_scalarmult_BYTES];
	
	//capture the excecution argments
	int c;
	char* out_name = NULL;
	while((c = getopt(argc,argv,"o:a:b:h")) != -1){
		switch(c){
			case 'o' :
				out_name = optarg ;
				break;
			case 'a' :
				alicia_private_key = atoi(optarg);
				break;
			case 'b' :
				bob_private_key = atoi(optarg);
				break;
			case 'h':
				Print_Help();
				return 0;
			default:
				Print_Help();
				return -1;		
		}
	}

	if(out_name == NULL){
		fprintf(stderr, "\n[ERROR] no outpout file is given\n");
		return -1;
	}


	if( alicia_private_key == 0 ){
		//if not input has been given 
		crypto_box_keypair(alice_publickey, alice_privatekey);
		
	}else{
		
		memset(alice_privatekey, 0, crypto_box_PUBLICKEYBYTES);
    	for (int i = 0; i < sizeof(alicia_private_key); i++) {
        	alice_privatekey[i] = (alicia_private_key >> (i * 8)) & 0xFF;  // Extract each byte
    	}

    	if(0 != crypto_scalarmult_base(alice_publickey,alice_privatekey)){
    		fprintf(stderr, "\n[ERROR]\n");
			return -1;
    	}

	}

	if(bob_private_key == 0){
		
		crypto_box_keypair(bob_publickey, bob_privatekey);

	}else{
		memset(bob_privatekey, 0, crypto_box_PUBLICKEYBYTES);
    	for (int i = 0; i < sizeof(bob_private_key); i++) {
        	bob_privatekey[i] = (bob_private_key >> (i * 8)) & 0xFF;  // Extract each byte
    	}

    	if(0 != crypto_scalarmult_base(bob_publickey,bob_privatekey)){
    		fprintf(stderr, "\n[ERROR]\n");
			return -1;
    	}


	}


    //thats the secret
    if(crypto_scalarmult(shared_secret_Alice, alice_privatekey , bob_publickey) != 0 ){
    	fprintf(stderr, "\n[ERROR]\n");
    	return -1;
    }
	if(crypto_scalarmult(shared_secret_Bob, bob_privatekey , alice_publickey) != 0 ){
    	fprintf(stderr, "\n[ERROR]\n");
    	return -1;
    }

    unsigned char* inputs[6]={alice_privatekey,bob_privatekey,alice_publickey,bob_publickey,shared_secret_Alice,shared_secret_Bob};
    //thats the secret

	Write_to_file(out_name , inputs);
	
}
Elliptic-Curve Diffie-Hellman:

	In the first part of the project , we are implementing the ecdh (Elliptic-Curve Diffie-Hellman) algorithm. 
	To accomplish that we are using the libsodium library, which provide as all things need it.
	The program works in 2 ways, either the user will enter the private key of each party or the program ll produce a random one. In this case, no input entered the program ll create a random priv-public key pair (with crypto_box_keypair) where then will produce the secret based of the ecdh algorythm (with crypto_scalarmult). Now if input is given our program will convert the input to unsigned char array in order to work with libsodium , after that it will generate the public key (with crypto_scalarmult_base) and then we follow the same logic as before. Finally, the code will write in the given file, the two partys public keys and secrets from msb to lsb in hex and, with idicating if secret match or not.
	To use the program follow the command line menu below or enter -h to see it it in the command line.

	Command Line Options for ECDH Tool:
	-o path Path to output file
	-a number Alice's private key (optional)
	-b number Bob's private key (optional)
	-h This help message


RSA Algorithm:

File rsa_assign.c:
	This is out main file for our implementation of the RSA algorith, that contains our main method.
	In a while loop, we use the getopt method (The getopt() function is a builtin function in C and is used to parse command line arguments), which we use to get the user's option/command. Based on the user's command (i, o, k, g, a), the function veribale takes a specified value. Based on that specified value, by using switch, we execute the appropriate methods to match the assignment's requirements.

File rsa_assign_gener.c:
	Method Generate_Key:
		We create the veriables p and q, to which will be assigned values in the DF_key_Exc. In order for theri values to be random, we use the current time as a seed for randomness.

		-> Method DF_key_Exc:
			Here we try to calculate the values of veriables p, q, e and d. All the calculations are based on the requirments of the project and if any of those are not met, an appropriate message is printed on the terminal (e.g. n and p should be primes).
			In order to calculate e, we call a seperate method called Calc_e.

			-> Method Calc_e:
				In this method we calculate e and if everything is done correctly, true is returned.

		-> Method Write_to_file:
			This method writes the public key (n, d) set and the private key (n, e) set in different files. The names of these files are dynamically created based on the key's length (e.g. private_1024.key).

File rsa_enc_dec.c:
	Method encode:
		-> Method Read_Key:
			Its perpose is to return public key set, or the private key set, based on who calls it (encode or decode). Here, the Read_Key is called by encode, so it returns the public key set (n, d), which is used for the encryption.
			By using fgets, we read the first line of the file, and by using "," as a delimeter, we read n and d (as strings). We then convert those string to number (with base 10), and we assign them to the veriables n and d. If enything goes wrong during there operation, an appropriate message is printed.

		Continuing in the encode method, we open the plaintext.txt and we read the initial message by using fread. After successfully reading the inital message, in a for-loop, we convert it to an ASCII string represantation value. We make sure that every character is represented by 3-digits in ASCII (e.g. h is normaly 72, but we represent is as 072, which helps the decryprion logic/method). We then convert it to an mpz_t, in order to later encode.
		After that, we start encoding the ASCII represantation of the intial message. To perform the encryption, we use mpz_powm, in order to perform the operation: C = M^d mod n. We then save the cyphered message in the cypheredMessage file, and then we free the recources.

	Method decode:
		-> Method Read_Key:
			Its perpose is to return public key set, or the private key set, based on who calls it (encode or decode). Here, the Read_Key is called by dencode, so it returns the private key set (n, e), which is used for the decryption.
			We then open and read the cypheredMessage file, that contains the cyphered text, and by using the mpz_powm, we start the decryption operation: M = C^e mod n. We then follow the opposithe path as in the encode method, and we convert the decyphered message (number), to a string, which is the ASCII represantation of the initial message. Based on the fact that every 3-digits represents a single character, we perform the dycription (we also pay attention any trimmed zeros in the beggining of the ASCII represantation, by checking if the number of ASCII numbers ia dividable by 3). We then we store the decyphered message in a file. After that, we clear the resources.
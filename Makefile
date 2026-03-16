# Compiler
CC = gcc

# Compiler flags
CFLAGS = -Wall -g -O2

# Linker flags for GMP and Sodium
RSA_LDFLAGS = -lgmp -lgmpxx	# Links executable rsa with libraries: -lgmp -lgmpxx
ECDH_LDFLAGS = -lsodium		# Links executable ecdh with library: -lsodium

RSA_TARGET = rsa_assign_1	# Name of the RSA executable file
ECDH_TARGET = ecdh_assign_1	# Name of the ECDH executable file

RSA_SRCS = rsa_assign.c rsa_enc_dec.c rsa_key_gener.c	# Source files for the RSA project
ECDH_SRCS = ecdh.c										# Source files for the ECDH project

# Object files
RSA_OBJS = $(RSA_SRCS:.c=.o)
ECDH_OBJS = $(ECDH_SRCS:.c=.o)

# Build both executables
all: $(RSA_TARGET) $(ECDH_TARGET)

# Build the RSA executable
$(RSA_TARGET): $(RSA_OBJS)
	$(CC) $(CFLAGS) -o $(RSA_TARGET) $(RSA_OBJS) $(RSA_LDFLAGS)

# Build the ECDH executable
$(ECDH_TARGET): $(ECDH_OBJS)
	$(CC) $(CFLAGS) -o $(ECDH_TARGET) $(ECDH_OBJS) $(ECDH_LDFLAGS)

# Rule to build object files from source files
%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(RSA_OBJS) $(ECDH_OBJS) $(RSA_TARGET) $(ECDH_TARGET)

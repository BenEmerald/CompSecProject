#include<openssl/evp.h>
#include<openssl/rand.h>
#include<cstdio>
#include<cstring>

void encrypt(const EVP_CIPHER* mode, unsigned char* key, unsigned char* iv, unsigned char* in, unsigned char* out) 
{
	int n;
	EVP_CIPHER_CTX* ctx=EVP_CIPHER_CTX_new();
	EVP_EncryptInit_ex(ctx,mode,NULL,key,iv);
	EVP_CIPHER_CTX_set_padding(ctx,0);
	EVP_EncryptUpdate(ctx,out,&n,in,64);
	EVP_CIPHER_CTX_free(ctx);
}
void show(const char* label,unsigned char* data) 
{
	for(int i=0;i<4;i++) {
		printf("%s block %d: ",label, i);
		for(int j=0;j<16;j++)
			printf("%02x", data[i*16+j]);
		printf("\n");
	}
}
int main() {
	unsigned char key[16], iv[16];
	RAND_bytes(key,16);
	RAND_bytes(iv,16);
	unsigned char plain[64];
	memcpy(plain,"ECB PENGUIN",16);	
	memcpy(plain+16,"ECB PENGUIN",16);
	memcpy(plain+32,"ECB DOLPHIN",16);
	memcpy(plain+48,"ECB PENGUIN",16);
	
	unsigned char ecb[64],cbc[64];
	encrypt(EVP_aes_128_ecb(), key, NULL, plain, ecb);
	encrypt(EVP_aes_128_cbc(), key, iv, plain, cbc);

	show("ECB",ecb);
	printf("\n");
	show("CBC",cbc);
	return 0;
}

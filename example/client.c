#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <errno.h>

#define PORT 8080

int main() {
    int sock = 0;
    struct sockaddr_in serv_addr;
    
    // Payload 1: 0102030405060708090a
    unsigned char payload1[] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a};
    // Payload 2: 11121314151617181920
    unsigned char payload2[] = {0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x20};
    // Payload 3: 21222324252627282930
    unsigned char payload3[] = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x30};

    if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        printf("\n Socket creation error \n");
        return -1;
    }

    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(PORT);

    if (inet_pton(AF_INET, "127.0.0.1", &serv_addr.sin_addr) <= 0) {
        printf("\nInvalid address/ Address not supported \n");
        return -1;
    }

    if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
        printf("\nConnection Failed \n");
        return -1;
    }

    printf("Sending payload 1...\n");
    if (send(sock, payload1, sizeof(payload1), 0) < 0) {
        perror("Send 1 failed");
    } else {
        printf("Send 1 success\n");
    }

    sleep(1);

    printf("Sending payload 2...\n");
    if (send(sock, payload2, sizeof(payload2), 0) < 0) {
        perror("Send 2 failed");
        printf("Error code: %d\n", errno);
    } else {
        printf("Send 2 success\n");
    }

    sleep(1);

    printf("Sending payload 3...\n");
    if (send(sock, payload3, sizeof(payload3), 0) < 0) {
        perror("Send 3 failed");
        printf("Error code: %d\n", errno);
    } else {
        printf("Send 3 success\n");
    }

    close(sock);
    return 0;
}

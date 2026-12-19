#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>

char files[1024];
char ls_cmd[50];

void exec(char *cmd){
    char buffer[1024];
    FILE *pipe = popen(cmd, "r");
    if (!pipe) {
    perror("popen failed");
    return;
    }
    while (fgets(buffer, sizeof(buffer), pipe) != NULL) {
        strcat(files, buffer);
    }
    pclose(pipe);
}

void set_ls_cmd(char *path, int len){
    char ls_cmd_elf[50] = "ls ";
    memcpy(ls_cmd_elf + 3, path, len);
    memcpy(ls_cmd, ls_cmd_elf, len+3);
    return;
}

void fstr(char *str){
    char pass_char[] = " abcdefghijklmnopqrstuvwxyzABCDEFGLIJKLMNOPQRSTUVWXYZ0123456789/-._";
    int i = 0;
    while (i < 0x100)
    {
        if (str[i] == '\n'){
            str[i] = '\0';
        }
        i++;
    }
    i = 0;
    while (i < 0x100)
    {
        if (strchr(pass_char, str[i]) == NULL){
            str[i] = ' ';
            str[i+1] = '#';
            puts("这里不是web, 别想 &&cat /flag");
            break;
        }
        i++;
    }
    return;
}

int main(){
    char path[0x100];
    int n = read(0, path, 0x100);
    fstr(path);
    set_ls_cmd(path, n);
    exec(ls_cmd);
    printf("%s", files);
    exit(0);
    return 0;
}

void gadgets() {
    __asm__ volatile (
        "pop %rdi;"
        "ret;"
    );
}
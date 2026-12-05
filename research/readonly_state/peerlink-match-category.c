#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static int rd(int fd,uint64_t p,void *v,size_t n){return p && pread(fd,v,n,(off_t)p)==(ssize_t)n;}
static uint64_t ptr(int fd,uint64_t p){uint64_t x=0;return rd(fd,p,&x,sizeof(x))?x:0;}
int main(int argc,char**argv){
 if(argc!=2)return 2;
 long pid=strtol(argv[1],0,10);if(pid<=0)return 2;
 char path[64],line[1024],perms[8];unsigned long long s,e,o,base=0;
 snprintf(path,sizeof(path),"/proc/%ld/maps",pid);FILE *f=fopen(path,"r");if(!f)return 3;
 while(fgets(line,sizeof(line),f)) if(strstr(line,"/libUE4.so") && sscanf(line,"%llx-%llx %7s %llx",&s,&e,perms,&o)==4 && !o){base=s;break;}
 fclose(f);if(!base)return 4;
 snprintf(path,sizeof(path),"/proc/%ld/mem",pid);int fd=open(path,O_RDONLY|O_CLOEXEC);if(fd<0)return 5;
 const uint8_t expected[]={0xfc,0x7a,0x6e,0x42,0x48,0x3e,0xda,0x80,0x87,0x2b,0x78,0x4c,0x69,0xf7,0xb5,0xe4};
 uint8_t build[sizeof(expected)];if(!rd(fd,base+0x318,build,sizeof(build))||memcmp(build,expected,sizeof(build))){close(fd);return 6;}
 uint64_t root=ptr(fd,base+0xa879d20);uint64_t model=root?ptr(fd,root+0x20):0;
 uint64_t context=ptr(fd,base+0xa8b8a18);uint64_t launch=root?ptr(fd,root+0xe8):0;uint32_t category=0, launch_kind=0;uint8_t mode=0;
 int ok=model&&context&&launch&&rd(fd,model+0x30,&category,sizeof(category))&&rd(fd,launch+8,&launch_kind,sizeof(launch_kind))&&rd(fd,context,&mode,sizeof(mode));
 close(fd);if(!ok){puts("category unavailable");return 7;}
 printf("category=%u launch_kind=%u context_mode=%u\n",category,launch_kind,(unsigned)mode);return 0;
}

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Disposable-test observer: reads only selected counters from /proc/PID/mem. */
static int read_at(int fd, uint64_t address, void *out, size_t size) {
    if (address == 0 || address > INT64_MAX) return 0;
    return pread(fd, out, size, (off_t)address) == (ssize_t)size;
}

static uint64_t image_base(pid_t pid) {
    char path[64], line[1024], perms[8];
    unsigned long long start, end, offset;
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    uint64_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, "/libUE4.so")) continue;
        if (sscanf(line, "%llx-%llx %7s %llx", &start, &end, perms, &offset) == 4 && offset == 0) {
            base = (uint64_t)start;
            break;
        }
    }
    fclose(f);
    return base;
}

static int byte_at(int fd, uint64_t address) {
    uint8_t value;
    return read_at(fd, address, &value, sizeof(value)) ? (int)value : -1;
}

static int word_at(int fd, uint64_t address) {
    uint32_t value;
    return read_at(fd, address, &value, sizeof(value)) ? (int)value : -1;
}

static uint64_t pointer_at(int fd, uint64_t address) {
    uint64_t value = 0;
    return read_at(fd, address, &value, sizeof(value)) ? value : 0;
}

static int pointer_present_at(int fd, uint64_t address) {
    uint64_t value;
    return read_at(fd, address, &value, sizeof(value)) ? value != 0 : -1;
}

static int selftest(void) {
    volatile uint64_t sample = UINT64_C(0x1234567890abcdef);
    uint64_t out = 0;
    int fd = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 1;
    int ok = read_at(fd, (uint64_t)(uintptr_t)&sample, &out, sizeof(out)) && out == sample;
    ok = ok && !read_at(fd, 0, &out, sizeof(out));
    uint8_t queue[0x150] = {0};
    const uint32_t key = 0x203, state = 1, counter = 42;
    const uint64_t result = 0x1234;
    memcpy(queue+0x50, &key, sizeof(key));
    memcpy(queue+0x54, &state, sizeof(state));
    memcpy(queue+0x58, &counter, sizeof(counter));
    memcpy(queue+0x148, &result, sizeof(result));
    queue[0x60] = 1;
    uint64_t address = (uint64_t)(uintptr_t)queue;
    ok = ok && word_at(fd, address+0x50) == 0x203 && word_at(fd, address+0x54) == 1;
    ok = ok && word_at(fd, address+0x58) == 42 && byte_at(fd, address+0x60) == 1;
    ok = ok && pointer_present_at(fd, address+0x148) == 1 && pointer_present_at(fd, 1) == -1;
    close(fd);
    if (!ok) return 1;
    puts("read-only memory observer self-test passed");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--selftest") == 0) return selftest();
    if (argc != 3) return 2;
    long parsed_pid = strtol(argv[1], NULL, 10);
    long duration = strtol(argv[2], NULL, 10);
    if (parsed_pid <= 0 || duration <= 0 || duration > 900) return 2;
    pid_t pid = (pid_t)parsed_pid;
    uint64_t base = image_base(pid);
    if (!base) { fprintf(stderr, "engine map unavailable\n"); return 3; }
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { fprintf(stderr, "memory read unavailable: %s\n", strerror(errno)); return 4; }
    const uint8_t expected[] = {0xfc,0x7a,0x6e,0x42,0x48,0x3e,0xda,0x80,
                                0x87,0x2b,0x78,0x4c,0x69,0xf7,0xb5,0xe4};
    uint8_t build[sizeof(expected)];
    if (!read_at(fd, base + 0x318, build, sizeof(build)) || memcmp(build, expected, sizeof(build))) {
        fprintf(stderr, "unsupported engine build\n"); close(fd); return 5;
    }
    puts("time_ms,match,phase,subphase,core,resume_complete,resume_state,resume_waiting,resume_mode,flag148,flag149,flag14e,flag159,flag169a4,gate,frame,pending_stop,stopped,demo_manager_present,demo_manager_busy,demo_actor_present,settings_present,settings_state,settings_ready,settings_changed,settings_seen,context_mode,queue_present,queue_key,queue_state,queue_counter,queue_result_present,queue_slot60,queue_slot80,queue_slota0,queue_slotc0,queue_slote0");
    fflush(stdout);
    struct timespec interval = {.tv_sec = 0, .tv_nsec = 100000000};
    struct timespec start, wall, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    while (1) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec - start.tv_sec >= duration) break;
        uint64_t match = 0;
        if (!read_at(fd, base + 0xa7eec10, &match, sizeof(match))) break;
        int phase=-1, sub=-1, core=-1, complete=-1, resume_state=-1, waiting=-1, mode=-1;
        int f148=-1, f149=-1, f14e=-1, f159=-1, f169a4=-1;
        if (match) {
            phase=byte_at(fd, match+0x138); sub=byte_at(fd, match+0x139);
            complete=byte_at(fd, match+0x141); resume_state=word_at(fd, match+0x2cc);
            waiting=byte_at(fd, match+0x2d0); mode=byte_at(fd, match+0x2d1);
            f148=byte_at(fd, match+0x148); f149=byte_at(fd, match+0x149);
            f14e=byte_at(fd, match+0x14e); f159=byte_at(fd, match+0x159);
            f169a4=byte_at(fd, match+0x169a4);
            uint64_t coreptr=pointer_at(fd, match+0x2f8);
            if (coreptr && pointer_at(fd, coreptr)==base+0x9b30aa0) core=word_at(fd, coreptr+8);
            if (pointer_at(fd, base+0xa7eec10)!=match) {
                nanosleep(&interval, NULL);
                continue;
            }
        }
        int gate=byte_at(fd, base+0xa7fc5c0), frame=-1, pending=-1, stopped=-1;
        uint64_t service=pointer_at(fd, base+0x9cf6bd8);
        if (service && pointer_at(fd, service)==base+0x9b45790) {
            uint64_t inner=pointer_at(fd, service+8);
            uint64_t controller=inner ? pointer_at(fd, inner+0xa0) : 0;
            if (controller && pointer_at(fd, controller)==base+0x9b45b90) {
                frame=word_at(fd, controller+0x30);
                pending=byte_at(fd, controller+0x45);
                stopped=byte_at(fd, controller+0x49);
            }
        }
        uint64_t manager=pointer_at(fd, base+0xa8591c0);
        int manager_busy=manager ? word_at(fd, manager+0x59c) : -1;
        uint64_t actor=0;
        int actor_present=-1;
        if (manager && read_at(fd, manager+0x70, &actor, sizeof(actor))) actor_present=actor != 0;
        uint64_t settings=pointer_at(fd, base+0xa884b28);
        int settings_state=-1, settings_ready=-1, settings_changed=-1, settings_seen=-1;
        if (settings) {
            settings_state=word_at(fd, settings+0x70);
            settings_ready=byte_at(fd, settings+0x1d0);
            settings_changed=byte_at(fd, settings+0x328);
            settings_seen=byte_at(fd, settings+0x329);
            if (pointer_at(fd, base+0xa884b28)!=settings) {
                nanosleep(&interval, NULL);
                continue;
            }
        }
        uint64_t service_inner=service ? pointer_at(fd,service+8) : 0;
        uint64_t context=pointer_at(fd,base+0xa8b8a18);
        int context_mode=context ? byte_at(fd,context) : -1;
        uint64_t queue=(service_inner && pointer_at(fd,service)==base+0x9b45790)
            ? pointer_at(fd,service_inner+0xe0) : 0;
        int queue_key=-1, queue_state=-1, queue_counter=-1, queue_result=-1;
        int q60=-1, q80=-1, qa0=-1, qc0=-1, qe0=-1;
        if (queue) {
            queue_key=word_at(fd,queue+0x50); queue_state=word_at(fd,queue+0x54);
            queue_counter=word_at(fd,queue+0x58);
            queue_result=pointer_present_at(fd,queue+0x148);
            q60=byte_at(fd,queue+0x60); q80=byte_at(fd,queue+0x80);
            qa0=byte_at(fd,queue+0xa0); qc0=byte_at(fd,queue+0xc0);
            qe0=byte_at(fd,queue+0xe0);
        }
        clock_gettime(CLOCK_REALTIME, &wall);
        int64_t ms=(int64_t)wall.tv_sec*1000 + wall.tv_nsec/1000000;
        printf("%" PRId64 ",%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d\n",
               ms, match != 0, phase, sub, core, complete, resume_state, waiting, mode, f148, f149, f14e, f159, f169a4,
               gate, frame, pending, stopped, manager != 0, manager_busy, actor_present,
               settings != 0, settings_state, settings_ready, settings_changed, settings_seen,
               context_mode, queue!=0, queue_key, queue_state, queue_counter, queue_result, q60, q80, qa0, qc0, qe0);
        fflush(stdout);
        nanosleep(&interval, NULL);
    }
    close(fd);
    return 0;
}

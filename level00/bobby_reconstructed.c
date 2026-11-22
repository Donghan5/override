/*
 * bobby.c  —  BEHAVIORAL RECONSTRUCTION (NOT the real source)
 * ===========================================================
 * We never read /opt/override/bobby (mode -rwx------ flag00). This file is
 * reverse-engineered purely from observed network behavior + the leaked
 * stack layout. It is written so that, compiled as noted below, it behaves
 * identically to the real service for exploitation purposes.
 *
 * Evidence → code mapping
 * -----------------------
 *  - Forking TCP server on :4243, child handles connection  ... main()
 *  - We talk to it as plain stdio over the socket            ... dup2(c,0/1/2)
 *  - Per iteration we see:
 *        "[MATRIX] Bobby Newmark — unauthorized access detected.\n"
 *        "[BOBBY] You don't know what you've gotten into: "
 *    then our input is consumed, then:
 *        "[BOBBY] Input received.\n"                          ... echo_once()
 *  - Sending 72 bytes keeps it alive and re-prompts;
 *    sending 80 bytes prints the ACK then dies instantly     ... stack canary,
 *        => canary check fires on FUNCTION RETURN, and the ACK
 *           is printed BEFORE the return. So the read+ACK live in a
 *           function that RETURNS every iteration, and the loop is in
 *           its caller (otherwise the canary check wouldn't run each time).
 *  - offset(input → canary) = 72                             ... char buf[64]
 *        (gcc -fstack-protector places buf[64] at rbp-0x50, canary at rbp-8
 *         => 0x50-8 = 72). buf size 64 is inferred from this, not confirmed.
 *  - No newline required to proceed (72 'A' with no '\n' is accepted)
 *        => input via read(2), not gets/fgets/scanf("%s")    ... read(0,buf,N)
 *  - Fixed low code addresses (0x401483 saved-ret, 0x4014e0, 0x40137b) stayed
 *        stable across service restarts => NON-PIE *behavior*.
 *        CAVEAT: the 42 subject specifies PIE for every level, which conflicts
 *        with this observation. The ELF type could NOT be independently verified
 *        (binary unreadable). We model it as -no-pie because that is what the
 *        black-box behavior matches. NOTE: the solve never used/leaked an image
 *        base — 0x40137b was found behaviorally (scanwin), which works even under
 *        PIE because fork() freezes base+canary for a whole parent lifetime. The
 *        only PIE-sensitive part is REUSING 0x40137b across restarts; if truly
 *        PIE you just re-run scanwin per lifetime (no base leak needed).
 *  - A hidden code path at 0x40137b execs a shell as flag00  ... give_shell()
 *        (unreferenced in normal flow => dead/backdoor function)
 *
 * Unknowns (plausible guesses, do not affect the exploit)
 * -------------------------------------------------------
 *  - exact buf size (64), exact read count (>= 0x200 here; any value > 72 works)
 *  - give_shell() uses system("/bin/sh") vs execve/execl — behaviorally same
 *  - presence of setvbuf()/alarm(), exact function names
 *
 * Build to match the target:
 *   gcc -no-pie -fno-pic -fstack-protector-all -O0 -o bobby bobby.c
 *   # dynamically linked (uses libc system())
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define PORT 4243

/* ---- hidden win / backdoor path (observed at ~0x40137b) ----
 * Never called from normal control flow; only reachable by overwriting
 * echo_once()'s saved return address with its address.
 * Because the child already has the socket on fd 0/1/2, the shell is
 * interactive over the same TCP connection, running as flag00. */
void give_shell(void)
{
    system("/bin/sh");
    _exit(0);
}

/* ---- the vulnerable leaf: returns every call, so the canary is checked
 * on each return. char buf[64] -> 72 bytes to the canary. ---- */
void echo_once(void)
{
    char buf[64];

    puts("[MATRIX] Bobby Newmark \xe2\x80\x94 unauthorized access detected.");
    printf("[BOBBY] You don't know what you've gotten into: ");
    fflush(stdout);

    /* THE BUG: reads far more than sizeof(buf) into a 64-byte stack buffer */
    read(0, buf, 0x200);

    puts("[BOBBY] Input received.");
    fflush(stdout);
    /* epilogue: __stack_chk_fail() if the canary was smashed */
}

/* ---- loop lives in the caller; 0x401483 is the return site right after
 * the `call echo_once` here (returning there == continue the loop). ---- */
void handle(void)
{
    while (1)
        echo_once();
}

int main(void)
{
    int srv, cli;
    struct sockaddr_in addr;
    int one = 1;

    srv = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);

    bind(srv, (struct sockaddr *)&addr, sizeof(addr));
    listen(srv, 8);                 /* backlog 8 matches the observed listen() */

    /* parent lives for the whole service lifetime -> the canary is set once
     * here (per exec) and inherited by every forked child, which is why the
     * canary is stable across connections but changes on a service restart. */
    while (1) {
        cli = accept(srv, NULL, NULL);
        if (cli < 0)
            continue;

        if (fork() == 0) {          /* child: one connection */
            close(srv);
            dup2(cli, 0);
            dup2(cli, 1);
            dup2(cli, 2);
            close(cli);

            handle();               /* never returns in normal flow */
            _exit(0);
        }
        close(cli);                 /* parent keeps accepting */
    }
    return 0;
}

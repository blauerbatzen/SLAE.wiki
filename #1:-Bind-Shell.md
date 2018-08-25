# Assignment #1: Bind Shell
## Assignment
* Create a Shell_Bind_TCP shellcode
  * Binds to a port
  * Execs Shell on incoming connection
* Port number should be	easily configurable  

## Strategy
The analyzing of the shell_bind_tcp shellcode in the couse shows the general architecture of the expected shellcode:
1. Setting up a Socket with sycall 102
   1. Setting up the socket itself  with syscall 102 and first parameter 1 (SYS_SOCKET)
   2. Bind to a TCP port with syscall 102 und first parameter 2 (SYS_BIND)
   3. Listen on this TCP socket with syscall 102 and first parameter 4 (SYS_LISTEN)
   4. Waiting for incoming connections and accepting these with syscall 102 and first parameter 5 (SYS_ACCEPT)
2. Duplicating the file descriptors to the new socket connection with the dup2 syscall
3. Execve a /bin/sh

## Solution

As first part, we have to create the tcp socket using socketcall (syscall 102). The man page shows us the syntax:
![socketcall man page](/images/01_bindshell/01_01_man_socketcall.png)


 and socket function=1 for SYS_CONNECT with the following parameters:
* protocol=0 for IPPROTO_IP
* type=1 for SOCK_STREAM
* domain=2 for AF_INET

```asm
	;SOCKETCALL (for SOCKET)
	xor eax,eax
	mov al, 102 	;syscall=102 for socketcall
	xor ebx,ebx
	mov bl, 1	;socket function=1 for SYS_SOCKET

	;SYS_SOCKET arguments (in reverse order for stack)
	;int socket(int domain, int type, int protocol);
	xor edx,edx
	push edx	;protocol=0 for IPPROTO_IP
	push ebx	;type=1 for SOCK_STREAM
	push byte 0x02	;domain=2 for AF_INET
	mov ecx,esp	;Pointer to arguments on stack in ecx
	int 0x80	;Run syscall 102
	
	mov esi, eax	;save socket file descriptor
```
## Test
The Shellcode works as expected:


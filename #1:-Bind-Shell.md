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

## Test
The Shellcode works as expected:


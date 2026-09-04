import socket
import ipaddress
import time

ip = input("Enter a valid IP adress : ")

def validate_ip(ip):
    # raises ValueError if the input is not a valid IP address
    return str(ipaddress.ip_address(ip)).strip()

def scan(target, timeout=0.1):
    print("Scan for 65536 ports beings.. ")
    start = time.time()

    # try a TCP connection to every port in the range
    for port in range(1, 65536):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)  # keep the wait short so closed ports fail fast

        # connect_ex returns 0 only when the port accepts the connection
        if s.connect_ex((target, port)) == 0:
            print("[*] Port ", {port}, " is open")

        s.close()

    duration = time.time() - start
    print("Scan conducted in ", duration, " seconds.")

scan(validate_ip(ip))

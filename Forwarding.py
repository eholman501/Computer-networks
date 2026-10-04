from socket import *
import threading

# virtual addressing each node's real UDP port  its virtual IPs
# Every network is a /24, so 10.0.2  is 10.0.2.x
NODES = {
    "H1": {"port": 5001, "ips": ["10.0.1.2"], "neighbors": {"10.0.1.1": 5002},
           "routes": {"default": "10.0.1.1"}},
    "R 1": {"port": 5002, "ips": ["10.0.1.1", "10.1.0.1"], "neighbors": {"10.0.1.2": 5001, "10.1.0.2": 5003},
           "routes": {"10.0.2": "10.1.0.2"}},
    "R2": {"port": 5003, "ips": ["10.1.0.2", "10.0.2.1"], "neighbors": {"10.1.0.1": 5002, "10.0.2.2": 5004},
           "routes": {"10.0.1": "10.1.0.1"}},
    "H2": {"port": 5004, "ips": ["10.0.2.2"], "neighbors": {"10.0.2.1": 5003},
           "routes": {"default": "10.0.2.1"}},
}
name = input("Which node? (H1, R1, R2, H2): ").strip().upper()
me = NODES[name]

serverPort = me["port"]
serverSocket = socket(AF_INET, SOCK_DGRAM)
serverSocket.bind(('', serverPort))
print(name, "is ready to receive")


# static forwading
def next_hop(dst):
    if dst in me["neighbors"]:          
        return dst
    network = dst.rsplit(".", 1)[0]      
    return me["routes"].get(network, me["routes"].get("default"))


def send(src, dst, ttl, text):
    hop = next_hop(dst)
    if hop in me["neighbors"]:
        packet = f"{src}|{dst}|{ttl}|{text}"   # header source, destination, ttl + message
        serverSocket.sendto(packet.encode(), ('127.0.0.1', me["neighbors"][hop]))
        print(f"{name}: {src} -> {dst} sent to next hop {hop} (ttl {ttl})")
    else:
        print(f"{name}: no route to {dst}, dropped")


def receive():
    while True:
        try:
            message, clientAddress = serverSocket.recvfrom(2048)
        except ConnectionResetError:     
            continue
        src, dst, ttl, text = message.decode().split("|", 3)  
        if dst in me["ips"]:
            print(f"{name}: DELIVERED from {src}: {text}")
        elif int(ttl) > 1:
            send(src, dst, int(ttl) - 1, text)   


threading.Thread(target=receive, daemon=True).start()
print("To send, type: <destination IP> <message>   e.g.  10.0.2.2 hello")
while True:
    dst, _, text = input().partition(" ")
    send(me["ips"][0], dst, 16, text)
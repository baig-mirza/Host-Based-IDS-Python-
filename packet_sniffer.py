from scapy.all import *
from datetime import datetime

dns_table = {}
arp_table = {}

def log_alert(alert):
	print(alert)

	with open('alerts.log', 'a') as log_file:
		log_file.write(alert + '\n') 

def process_packet(packet):
	if packet.haslayer(TCP):
		flags = packet[TCP].flags
		if flags == 'S':
			reason = 'Possible SYN Packet Detected'
			source_ip = packet[IP].src
			destination_ip = packet[IP].dst
			timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

			alert = f'''
			========================================================
			Alert: TCP SYN Packet Detected
			========================================================
			Protocol: TCP
			Reason: SYN Packet Observed
			Source: {source_ip}
			Destination: {destination_ip}
			Time: {timestamp}
			=======================================================
			'''

			log_alert(alert)

	elif packet.haslayer(DNS) and packet[DNS].qr == 1 and packet.haslayer(DNSRR):
		domain = packet[DNSQR].qname.decode()
		answer = str(packet[DNSRR].rdata)
		timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

		if domain in dns_table:
			if answer not in dns_table[domain]:
				alert = f'''
				================================================
				Alert: Possible DNS Spoofing Detected
				================================================
				Protocol: DNS
				Reason: Previously unseen DNS response detected
				Domain: {domain}
				New returned IP address: {answer}
				Previously Seen Values: {dns_table[domain]}
				Time: {timestamp}
				===============================================
				'''

				log_alert(alert)
				dns_table[domain].add(answer)

		else:
			dns_table[domain] = {answer}


	elif packet.haslayer(ARP) and packet[ARP].op == 2:
		ip_address = packet[ARP].psrc
		mac_address = packet[ARP].hwsrc
		timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

		if ip_address in arp_table:
			if arp_table[ip_address] != mac_address:

				alert = f'''
				================================================
				Alert: Possible ARP Spoofing detected
				================================================
				Protocol: ARP
				Reason: IP address is associated with a different MAC address
				IP Address: {ip_address}
				Previous MAC: {arp_table[ip_address]}
				Current MAC: {mac_address}
				Time: {timestamp}
				===============================================
				'''

				log_alert(alert)
		else:
			arp_table[ip_address] = mac_address

		print('ARP: ', packet.summary())
sniff(prn=process_packet, count=100)

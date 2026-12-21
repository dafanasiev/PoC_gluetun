import socketserver
import threading


class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(self.client_address[0].encode())


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request[1].sendto(self.client_address[0].encode(), self.client_address)


tcp = socketserver.TCPServer(("", 9000), TCP)
threading.Thread(target=tcp.serve_forever, daemon=True).start()
socketserver.UDPServer(("", 9000), UDP).serve_forever()

"""A stand-in device for the tests: accepts (and closes) TCP connections on
the ports given as arguments."""

import selectors
import socket
import sys

selector = selectors.DefaultSelector()
for port in (int(argument) for argument in sys.argv[1:]):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", port))
    listener.listen(256)
    listener.setblocking(False)
    selector.register(listener, selectors.EVENT_READ)

while True:
    for key, _ in selector.select():
        try:
            connection, _ = key.fileobj.accept()
            connection.close()
        except OSError:
            pass

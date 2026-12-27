"""End-to-end TLS SMTP protocol fixture; no real mailbox, external host or credentials."""
from email import policy
from email.parser import BytesParser
import base64
import smtplib
import socketserver
import ssl
import subprocess
import tempfile
from pathlib import Path
from threading import Thread
from unittest.mock import patch

import test_identity
from app import lifecycle


class SmtpHandler(socketserver.StreamRequestHandler):
    def reply(self, value):
        self.wfile.write(value + b"\r\n")
        self.wfile.flush()

    def handle(self):
        self.reply(b"220 isolated SMTP fixture")
        while (line := self.rfile.readline(65536)):
            command, _, argument = line.rstrip(b"\r\n").partition(b" ")
            command = command.upper()
            if command in (b"EHLO", b"HELO"):
                self.reply(b"250-isolated SMTP fixture\r\n250 AUTH PLAIN")
            elif command == b"AUTH":
                scheme, _, encoded = argument.partition(b" ")
                if scheme != b"PLAIN" or base64.b64decode(encoded) != b"\x00fixture-user\x00fixture-password":
                    self.reply(b"535 invalid fixture authentication")
                else:
                    self.reply(b"235 authenticated")
            elif command in (b"MAIL", b"RCPT", b"RSET"):
                self.reply(b"250 accepted")
            elif command == b"DATA":
                self.reply(b"354 end with dot")
                data = bytearray()
                while (part := self.rfile.readline(65536)) != b".\r\n":
                    if not part or len(data) + len(part) > 65536:
                        return
                    data.extend(part[1:] if part.startswith(b"..") else part)
                self.server.messages.append(BytesParser(policy=policy.default).parsebytes(data))
                self.reply(b"250 stored in memory")
            elif command == b"QUIT":
                self.reply(b"221 goodbye")
                return
            else:
                self.reply(b"500 unsupported fixture command")


class TlsSmtpServer(socketserver.TCPServer):
    allow_reuse_address = True

    def __init__(self, address, context):
        self.context = context
        self.messages = []
        super().__init__(address, SmtpHandler)

    def get_request(self):
        sock, address = super().get_request()
        try:
            return self.context.wrap_socket(sock, server_side=True), address
        except ssl.SSLError:
            sock.close()
            raise


# Reuse test setup without registering inherited tests a second time.
import unittest
class IdentitySmtpTests(unittest.TestCase):
    setUpClass = classmethod(test_identity.IdentityTests.setUpClass.__func__)
    setUp = test_identity.IdentityTests.setUp
    register = test_identity.IdentityTests.register
    post = test_identity.IdentityTests.post
    status = test_identity.IdentityTests.status

    def test_real_tls_smtp_verification_and_recovery_and_bad_hostname(self):
        with tempfile.TemporaryDirectory(prefix="devguard-mail-fixture-") as temp:
            cert, key = Path(temp)/"cert.pem", Path(temp)/"key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                            "-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost",
                            "-keyout",str(key),"-out",str(cert)],
                           check=True, capture_output=True, timeout=30)
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(cert, key)
            client_context = ssl.create_default_context(cafile=str(cert))
            self.assertTrue(client_context.check_hostname)
            self.assertEqual(client_context.verify_mode, ssl.CERT_REQUIRED)
            real_smtp = smtplib.SMTP_SSL
            with TlsSmtpServer(("127.0.0.1",0), server_context) as server:
                thread=Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    def local_transport(host, port, *, context, timeout):
                        self.assertEqual(port,465)
                        self.assertIs(context,client_context)
                        return real_smtp(host,server.server_address[1],context=context,timeout=timeout)
                    with patch.multiple(lifecycle,RECOVERY_SMTP_HOST="localhost",RECOVERY_MAIL_FROM="fixture-sender@example.org",
                                        RECOVERY_SMTP_USERNAME="fixture-user",RECOVERY_SMTP_PASSWORD="fixture-password",
                                        RECOVERY_ENABLED=True), patch("app.lifecycle.ssl.create_default_context",return_value=client_context), \
                            patch("app.lifecycle.smtplib.SMTP_SSL",side_effect=local_transport):
                        self.assertEqual(self.post("email/start").status_code,202)
                        self.assertEqual(len(server.messages),1)
                        message=server.messages[0]
                        self.assertEqual(message["To"],self.credentials["email"])
                        self.assertEqual(message["Subject"],"DevGuard AI email verification")
                        code=message.get_body().get_content().splitlines()[1]
                        self.assertEqual(self.post("email/finish",{"code":code}).status_code,204)
                        self.assertTrue(self.status().json()["email_verified"])
                        self.assertEqual(self.post("password/recovery/start",{"email":self.credentials["email"]},{}).status_code,202)
                        self.assertEqual(len(server.messages),2)
                        message=server.messages[1]
                        self.assertEqual(message["Subject"],"DevGuard AI password recovery")
                        code=message.get_body().get_content().splitlines()[3]
                        self.assertEqual(self.post("password/recovery/finish",{"email":self.credentials["email"],"code":code,
                            "new_password":"fixture-new-password-123A7!"},{}).status_code,204)
                        # The same certificate is not valid for the IP address.
                        with patch.object(lifecycle,"RECOVERY_SMTP_HOST","127.0.0.1"):
                            lifecycle.send_identity_email(self.credentials["email"],"wrong host","fixture")
                        self.assertEqual(len(server.messages),2)
                finally:
                    server.shutdown()
                    thread.join(timeout=5)

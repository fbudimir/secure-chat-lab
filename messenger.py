import pickle
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import (
    hashes, serialization,
)
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
import hmac, hashlib


def gov_decrypt(gov_priv, message):
    """ TODO: Dekripcija poruke unutar kriptosustava javnog kljuca `Elgamal`
        gdje, umjesto kriptiranja jasnog teksta množenjem u Z_p, jasni tekst
        kriptiramo koristeci simetricnu sifru AES-GCM.

        Procitati poglavlje `The Elgamal Encryption Scheme` u udzbeniku
        `Understanding Cryptography` (Christof Paar , Jan Pelzl) te obratiti
        pozornost na `Elgamal Encryption Protocol`

        Dakle, funkcija treba:
        1. Izracunati `masking key` `k_M` koristeci privatni kljuc `gov_priv` i
           javni kljuc `gov_pub` koji se nalazi u zaglavlju `header`.
        2. Iz `k_M` derivirati kljuc `k` za AES-GCM koristeci odgovarajucu
           funkciju za derivaciju kljuca.
        3. Koristeci `k` i AES-GCM dekriptirati `gov_ct` iz zaglavlja da se
           dobije `sending (message) key` `mk`
        4. Koristeci `mk` i AES-GCM dekriptirati sifrat `ciphertext` orginalne
           poruke.
        5. Vratiti tako dobiveni jasni tekst.

        Naravno, lokalne varijable mozete proizvoljno imenovati.  Zaglavlje
        poruke `header` treba sadrzavati polja `gov_pub`, `gov_iv` i `gov_ct`.
        (mozete koristiti postojeci predlozak).

    """

    header, cipher = message

    try:
        k_M = gov_priv.exchange(ec.ECDH(), serialization.load_pem_public_key(header.gov_pub))
    except Exception as e:
        raise Exception("Diffie Hellman exchange error") from e

    try:
        k = kdf_gov(k_M)
    except Exception as e:
        raise Exception("Error in key derivation") from e

    try:
        mk = AESGCM(k).decrypt(header.gov_iv, header.gov_ct, None)
        plaintext = AESGCM(mk).decrypt(header.iv, cipher, None).decode()
    except Exception as e:
        raise Exception("Decryption error") from e

    return plaintext


def kdf_rk(rk, dh_out):
    output = HKDF(
        salt=rk,
        algorithm=SHA256(),
        length=64,
        info=b"root_key",
    ).derive(dh_out)

    return output[:32], output[32:]


def kdf_ck(ck):
    if ck is None:
        ck = b'\x00' * 32

    # 0x01 message
    mk = hmac.new(ck, b'\x01', hashlib.sha256).digest()

    # 0x02 message
    ck_next = hmac.new(ck, b'\x02', hashlib.sha256).digest()

    return mk, ck_next


def kdf_gov(key):
    return HKDF(
        salt=b'\x00' * 32,
        algorithm=SHA256(),
        length=32,
        info=b"gov_key",
    ).derive(key)


def create_auth_tag(header, mk):
    message = (
            header.iv +
            header.rat_pub +
            header.gov_pub +
            header.gov_iv +
            header.n.to_bytes(4) +
            header.pn.to_bytes(4)
    )

    return hmac.new(mk, message, hashlib.sha256).digest()


def ratchet_encrypt(conn, plaintext, gov_pub):
    conn.cks, mk = kdf_ck(conn.cks)

    iv = os.urandom(12)
    gov_iv = os.urandom(12)

    secret_for_gov, public_for_gov = generate_dh()

    public_for_gov_bytes = public_for_gov.public_bytes(
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
        encoding=serialization.Encoding.PEM
    )

    shared_key = secret_for_gov.exchange(ec.ECDH(), gov_pub)

    derived_shared_key = kdf_gov(shared_key)

    gov_ct = AESGCM(derived_shared_key).encrypt(gov_iv, mk, None)

    rat_pub_bytes = conn.dhs.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    header = Header(iv=iv, rat_pub=rat_pub_bytes, gov_pub=public_for_gov_bytes, gov_iv=gov_iv, gov_ct=gov_ct, n=conn.ns,
                    pn=conn.pn)
    try:
        header.auth_tag = create_auth_tag(header, mk)
    except Exception as e:
        raise Exception("Error in generating authentication tag from header") from e

    cipher = AESGCM(mk).encrypt(iv, plaintext.encode(), None)

    conn.ns += 1

    return header, cipher


def ratchet_decrypt(conn, message):
    header, cipher = message
    iv = header.iv

    plaintext = try_skipped(conn, message)

    if plaintext is not None:
        return plaintext

    if serialization.load_pem_public_key(header.rat_pub) != conn.dhr:
        skip_message_keys(conn, header.pn)
        dh_ratchet(conn, header)

    skip_message_keys(conn, header.n)
    conn.ckr, mk = kdf_ck(conn.ckr)
    conn.nr += 1

    try:
        test_auth_tag = create_auth_tag(header, mk)
    except Exception as e:
        raise Exception("Error in generating authentication tag from header") from e

    if header.auth_tag != test_auth_tag:
        raise Exception("Invalid header authentication tag")

    return AESGCM(mk).decrypt(iv, cipher, None).decode()


def try_skipped(conn, message):
    header, cipher = message
    iv = header.iv

    if (header.rat_pub, header.n) in conn.mk_skipped:
        mk = conn.mk_skipped[header.rat_pub, header.n]

        try:
            test_auth_tag = create_auth_tag(header, mk)
        except Exception as e:
            raise Exception("Error in generating authentication tag from header") from e

        if header.auth_tag != test_auth_tag:
            raise Exception("Invalid header authentication tag")

        del conn.mk_skipped[header.rat_pub, header.n]

        return AESGCM(mk).decrypt(iv, cipher, None).decode()
    else:
        return None


def skip_message_keys(conn, until):
    if conn.nr + Messenger.MAX_MSG_SKIP < until:
        raise Exception("Too many skipped message keys.")

    # jer inace conn.dhr "nije hashable"
    dhr_bytes = conn.dhr.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    if conn.ckr is not None:
        while conn.nr < until:
            conn.ckr, mk = kdf_ck(conn.ckr)
            conn.mk_skipped[dhr_bytes, conn.nr] = mk
            conn.nr += 1


def dh_ratchet(conn, header):
    conn.pn = conn.ns
    conn.ns = 0
    conn.nr = 0
    conn.dhr = serialization.load_pem_public_key(header.rat_pub)
    conn.dhs, _ = generate_dh()

    conn.rk, conn.ckr = kdf_rk(conn.rk, conn.dhs.exchange(ec.ECDH(), conn.dhr))
    conn.rk, conn.cks = kdf_rk(conn.rk, conn.dhs.exchange(ec.ECDH(), conn.dhr))


def generate_dh():
    # Signal koristi x25519 curve, ali u test file-u i u Connection klasi je implicirano gurano prema koristenju EC biblioteke
    # dhs = x25519.X25519PrivateKey.generate()
    dhs = ec.generate_private_key(ec.SECP384R1())
    dh_my_pub = dhs.public_key()

    return dhs, dh_my_pub


# Možete se (ako želite) poslužiti sa sljedeće dvije strukture podataka
@dataclass
class Connection:
    dhs: ec.EllipticCurvePrivateKey
    dhr: ec.EllipticCurvePublicKey
    rk: bytes = None
    cks: bytes = None
    ckr: bytes = None
    pn: int = 0
    ns: int = 0
    nr: int = 0
    mk_skipped: dict = field(default_factory=dict)
    active: bool = False


@dataclass
class Header:
    rat_pub: bytes
    iv: bytes
    gov_pub: bytes
    gov_iv: bytes
    gov_ct: bytes
    n: int = 0
    pn: int = 0
    auth_tag: bytes = None


# Dopusteno je mijenjati sve osim sučelja.
class Messenger:
    """ Klasa koja implementira klijenta za čavrljanje
    """

    MAX_MSG_SKIP = 10

    def __init__(self, username, ca_pub_key, gov_pub):
        """ Inicijalizacija klijenta

        Argumenti:
            username (str)      --- ime klijenta
            ca_pub_key (class)  --- javni ključ od CA (certificate authority)
            gov_pub (class) --- javni ključ od vlade

        Returns: None
        """
        self.username = username
        self.ca_pub_key = ca_pub_key
        self.gov_pub = gov_pub
        self.conns = {}

        # u slucaju kreiranja vise certifikata, gleda se onaj zadnji dhs
        self.most_recent_dhs = None

    def init_conn(self, username, sending: bool):

        if username not in self.conns:
            raise Exception("Failed to initialize connection, user not in connection list.")

        conn = self.conns[username]

        if conn.active:
            return  # vec aktivna

        if not conn.dhr or not conn.dhs:
            raise Exception("Required connection variables missing.")

        try:
            # prvi diffie hellman exchange
            shared_secret = conn.dhs.exchange(ec.ECDH(), conn.dhr)
        except Exception as e:
            raise Exception("Diffie Hellman exchange error.") from e

        # inicijalni root key
        initial_rk = b'\x00' * 32  # 32 bajta cistih nula

        try:
            if sending:
                conn.rk, conn.cks = kdf_rk(initial_rk, shared_secret)
            else:
                conn.rk, conn.ckr = kdf_rk(initial_rk, shared_secret)
        except Exception as e:
            raise Exception("Error in key derivation.") from e

        conn.active = True

        # print(f"Connection with {username} initialized.")

        return conn

    def generate_certificate(self):
        """ TODO: Metoda generira i vraća certifikacijski objekt.

        Metoda generira inicijalni par Diffie-Hellman ključeva. Serijalizirani
        javni ključ, zajedno s imenom klijenta, pohranjuje se u certifikacijski
        objekt kojeg metoda vraća. Certifikacijski objekt može biti proizvoljnog
        tipa (npr. dict ili tuple). Za serijalizaciju ključa možete koristiti
        metodu `public_bytes`; format (PEM ili DER) je proizvoljan.

        Certifikacijski objekt koji metoda vrati bit će potpisan od strane CA te
        će tako dobiveni certifikat biti proslijeđen drugim klijentima.

        Returns: <certificate object>
        """

        if not self.username:
            raise Exception("This user does not have a username.")

        dhs, dh_my_pub = generate_dh()
        dh_my_pub_bytes = dh_my_pub.public_bytes(
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
            encoding=serialization.Encoding.PEM
        )

        certificate = {
            "username": self.username,
            "public_key": dh_my_pub_bytes,
        }

        self.most_recent_dhs = dhs

        return certificate

    def receive_certificate(self, cert_data, cert_sig):
        """ TODO: Metoda verificira certifikat od `CA` i sprema informacije o
                  klijentu.

        Argumenti:
        cert_data --- certifikacijski objekt
        cert_sig  --- digitalni potpis od `cert_data`

        Returns: None

        Metoda prima certifikat --- certifikacijski objekt koji sadrži inicijalni
        Diffie-Hellman javni ključ i ime klijenta s kojim želi komunicirati te njegov
        potpis. Certifikat se verificira pomoću javnog ključa CA (Certificate
        Authority), a ako verifikacija uspije, informacije o klijentu (ime i javni
        ključ) se pohranjuju. Javni ključ CA je spremljen tijekom inicijalizacije
        objekta.

        U slučaju da verifikacija ne prođe uspješno, potrebno je baciti iznimku.

        """

        if not cert_data["username"] or not cert_data["public_key"]:
            raise Exception("Missing required fields in the received certificate.")

        try:
            # pickle jer je cert_sig isto serijaliziran s pickle
            self.ca_pub_key.verify(cert_sig, pickle.dumps(cert_data), ec.ECDSA(hashes.SHA256()))
        except Exception as e:
            raise Exception("Cert verification failed.") from e

        user_pk = serialization.load_pem_public_key(cert_data["public_key"])
        if not user_pk or user_pk == "":
            raise Exception("User's public key does not exist")

        if not self.most_recent_dhs:
            raise Exception("No generated certificate.")

        self.conns[cert_data["username"]] = Connection(dhs=self.most_recent_dhs, dhr=user_pk)

        return None

    def send_message(self, username, message):
        """ TODO: Metoda šalje kriptiranu poruku `message` i odgovarajuće
                  zaglavlje korisniku `username`.

        Argumenti:
        message  --- poruka koju ćemo poslati
        username --- korisnik kojem šaljemo poruku

        returns: (header, ciphertext).

        Zaglavlje poruke treba sadržavati podatke potrebne
        1) klijentu da derivira nove ključeve i dekriptira poruku;
        2) Velikom Bratu da dekriptira `sending` ključ i dode do sadržaja poruke.

        Pretpostavite da već posjedujete certifikacijski objekt klijenta (dobiven
        pomoću metode `receive_certificate`) i da klijent posjeduje vaš. Ako
        prethodno niste komunicirali, uspostavite sesiju generiranjem ključeva po-
        trebnih za `Double Ratchet` prema specifikaciji. Inicijalni korijenski ključ
        (`root key` za `Diffie-Hellman ratchet`) izračunajte pomoću ključa
        dobivenog u certifikatu i vašeg inicijalnog privatnog ključa.

        Svaka poruka se sastoji od sadržaja i zaglavlja. Svaki put kada šaljete
        poruku napravite korak u lancu `symmetric-key ratchet` i lancu
        `Diffie-Hellman ratchet` ako je potrebno prema specifikaciji (ovo drugo
        možete napraviti i prilikom primanja poruke); `Diffie-Helman ratchet`
        javni ključ oglasite putem zaglavlja. S novim ključem za poruke
        (`message key`) kriptirajte i autentificirajte sadržaj poruke koristeći
        simetrični kriptosustav AES-GCM; inicijalizacijski vektor proslijedite
        putem zaglavlja. Dodatno, autentificirajte odgovarajuća polja iz
        zaglavlja, prema specifikaciji.

        Sve poruke se trebaju moći dekriptirati uz pomoć privatnog kljuca od
        Velikog brata; pripadni javni ključ dobiti ćete prilikom inicijalizacije
        kli- jenta. U tu svrhu koristite protokol enkripcije `ElGamal` tako da,
        umjesto množenja, `sending key` (tj. `message key`) kriptirate pomoću
        AES-GCM uz pomoć javnog ključa od Velikog Brata. Prema tome, neka
        zaglavlje do- datno sadržava polja `gov_pub` (`ephemeral key`) i
        `gov_ct` (`ciphertext`) koja predstavljaju izlaz `(k_E , y)`
        kriptosustava javnog kljuca `Elgamal` te `gov_iv` kao pripadni
        inicijalizacijski vektor.

        U ovu svrhu proučite `Elgamal Encryption Protocol` u udžbeniku
        `Understanding Cryptography` (glavna literatura). Takoder, pročitajte
        dokumentaciju funkcije `gov_decrypt`.

        Za zaglavlje možete koristiti već dostupnu strukturu `Header` koja sadrži
        sva potrebna polja.

        Metoda treba vratiti zaglavlje i kriptirani sadrzaj poruke kao `tuple`:
        (header, ciphertext).

        """

        if username not in self.conns:
            raise Exception("Uncertified user.")

        if not self.conns[username].active:
            try:
                self.init_conn(username, True)
            except Exception as e:
                raise Exception("Error in initializing connection.") from e

        conn = self.conns[username]

        try:
            header, cipher = ratchet_encrypt(conn, message, self.gov_pub)
        except Exception as e:
            raise Exception("Error in message encryption") from e

        # print(f"Sent message to {username}: {message}")

        return header, cipher

    def receive_message(self, username, message):
        """ TODO: Primanje poruke od korisnika

        Argumenti:
        message  -- poruka koju smo primili
        username -- korisnik koji je poslao poruku

        returns: plaintext

        Metoda prima kriptiranu poruku od korisnika s imenom `username`.
        Pretpostavite da već posjedujete certifikacijski objekt od korisnika
        (dobiven pomoću `receive_certificate`) i da je korisnik izračunao
        inicijalni `root` ključ uz pomoć javnog Diffie-Hellman ključa iz vašeg
        certifikata.  Ako već prije niste komunicirali, uspostavite sesiju tako
        da generirate nužne `double ratchet` ključeve prema specifikaciji.

        Svaki put kada primite poruku napravite `ratchet` korak u `receiving`
        lanacu (i `root` lanacu ako je potrebno prema specifikaciji) koristeći
        informacije dostupne u zaglavlju i dekriptirajte poruku uz pomoć novog
        `receiving` ključa. Ako detektirate da je integritet poruke narušen,
        zaustavite izvršavanje programa i generirajte iznimku.

        Metoda treba vratiti dekriptiranu poruku.

        """

        if username not in self.conns:
            raise Exception("Uncertified user.")

        if not self.conns[username].active:
            try:
                self.init_conn(username, False)
            except Exception as e:
                raise Exception("Error in initializing connection.") from e

        conn = self.conns[username]

        try:
            plaintext = ratchet_decrypt(conn, message)
        except Exception as e:
            raise Exception("Error in message decryption") from e

        # print(f"Received message from {username}: {plaintext}")

        return plaintext


########################################### TESTING
def generate_p384_key_pair():
    secret_key = ec.generate_private_key(ec.SECP384R1())
    public_key = secret_key.public_key()
    return secret_key, public_key
def sign_with_ecdsa(secret_key, data):
    signature = secret_key.sign(data, ec.ECDSA(hashes.SHA256()))
    return signature
###########################################

def main():
    ############################################ TESTING
    # Par kljuceva od CA
    ca_sk, ca_pk = generate_p384_key_pair()
    # Par kljuceva od vlade
    gov_sk, gov_pk = generate_p384_key_pair()
    ############################################

    # alice = Messenger('Alice', ca_pk, gov_pk)
    # bob = Messenger('Bob', ca_pk, gov_pk)
    #
    # alice_cert = alice.generate_certificate()
    # bob_cert = bob.generate_certificate()
    #
    # alice_cert_sign = sign_with_ecdsa(ca_sk, pickle.dumps(alice_cert))
    # bob_cert_sign = sign_with_ecdsa(ca_sk, pickle.dumps(bob_cert))
    #
    # alice.receive_certificate(bob_cert, bob_cert_sign)
    # bob.receive_certificate(alice_cert, alice_cert_sign)
    #
    # plaintext1 = 'Hi Bob!'
    # message = alice.send_message('Bob', plaintext1)
    # plaintext2 = gov_decrypt(gov_sk, message)
    # print(plaintext1 == plaintext2)


if __name__ == "__main__":
    main()

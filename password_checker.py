#!/usr/bin/env python3
"""
Password Strength Analyzer (simple version)

Features:
  1. Check password length, complexity and uniqueness
  2. Suggest stronger password alternatives

Run:  python password_checker.py
Only Python standard library. Python 3.8+.
"""

import getpass
import re
import secrets
import string

# ---------------------------------------------------------------- data ---- #

# Uniqueness check: passwords jo attackers sabse pehle try karte hain
COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456", "1234567", "12345678",
    "123456789", "1234567890", "qwerty", "qwerty123", "qwertyuiop", "abc123",
    "111111", "000000", "iloveyou", "admin", "admin123", "welcome", "welcome1",
    "letmein", "monkey", "dragon", "football", "baseball", "master", "sunshine",
    "princess", "login", "passw0rd", "shadow", "superman", "batman", "trustno1",
    "hello", "freedom", "whatever", "india", "india123", "krishna", "ganesh",
    "cricket", "sachin", "virat", "bharat", "mumbai", "delhi", "kanpur",
    "test", "test123", "guest", "root", "changeme",
}

# Leetspeak decode: p@ssw0rd -> password
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
                      "7": "t", "8": "b", "@": "a", "$": "s", "!": "i"})

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
SYMBOLS = "!@#$%^&*()-_=+?"

WORDS = (
    "anchor apple arrow basket beach bridge candle canyon carpet castle cherry "
    "cloud copper cotton crystal desert dolphin eagle ember falcon forest garden "
    "ginger glacier harbor honey island jacket jungle kettle lantern lemon marble "
    "meadow mirror mountain nectar ocean orchid pencil pepper pillow planet pocket "
    "rabbit river rocket saddle sailor silver spider spring summit sunset thunder "
    "tiger tunnel velvet violet walnut window winter wizard yellow zebra magnet "
    "puzzle compass lotus monsoon turmeric saffron mango chai bazaar peacock "
    "banyan jasmine"
).split()


# ------------------------------------------------------------ checking ---- #

def has_sequence(pw, min_len=3):
    """abc, 123, cba, 321 jaisi sequence detect karo."""
    low = pw.lower()
    run, step = 1, 0
    for i in range(1, len(low)):
        d = ord(low[i]) - ord(low[i - 1])
        if d in (1, -1) and (run == 1 or d == step):
            run += 1
            step = d
            if run >= min_len:
                return True
        else:
            run, step = (2, d) if d in (1, -1) else (1, 0)
    return False


def has_keyboard_pattern(pw, min_len=4):
    low = pw.lower()
    for row in KEYBOARD_ROWS:
        for r in (row, row[::-1]):
            for i in range(len(r) - min_len + 1):
                if r[i:i + min_len] in low:
                    return True
    return False


def check_password(pw):
    """Returns (score 0-100, label, list of problems, list of tips)."""
    problems, tips = [], []
    score = 0
    n = len(pw)

    # 1. LENGTH (max 40 points)
    if n < 8:
        problems.append(f"Bahut chhota hai ({n} chars). Kam se kam 8, better 12+.")
    elif n < 12:
        tips.append("Length 12+ rakho, ye sabse bada fark daalta hai.")
    score += min(n, 16) * 40 // 16

    # 2. COMPLEXITY (max 40 points, 10 per character type)
    checks = {
        "lowercase letters (a-z)": re.search(r"[a-z]", pw),
        "uppercase letters (A-Z)": re.search(r"[A-Z]", pw),
        "numbers (0-9)": re.search(r"\d", pw),
        "symbols (!@#$...)": re.search(r"[^A-Za-z0-9]", pw),
    }
    for name, found in checks.items():
        if found:
            score += 10
        else:
            tips.append(f"{name} add karo.")

    # 3. UNIQUENESS (max 20 points, penalties se kam hota hai)
    score += 20
    if pw.lower() in COMMON_PASSWORDS or pw.lower().translate(LEET) in COMMON_PASSWORDS:
        problems.append("Ye common password hai, attackers pehle yahi try karte hain.")
        score = min(score, 10)
    if re.search(r"(.)\1{2,}", pw):
        problems.append("Repeated characters hain (aaa, 111).")
        score -= 10
    if has_sequence(pw):
        problems.append("Sequence hai (abc, 123).")
        score -= 10
    if has_keyboard_pattern(pw):
        problems.append("Keyboard pattern hai (qwerty, asdf).")
        score -= 10
    if re.search(r"(19|20)\d{2}", pw):
        problems.append("Year/date jaisa pattern hai (1999, 2024).")
        score -= 5
    if n and len(set(pw)) < n / 2:
        problems.append("Bahut kam unique characters hain.")
        score -= 10

    score = max(0, min(100, score))
    if n < 8:
        score = min(score, 30)

    if score < 30:
        label = "VERY WEAK"
    elif score < 50:
        label = "WEAK"
    elif score < 70:
        label = "FAIR"
    elif score < 90:
        label = "STRONG"
    else:
        label = "VERY STRONG"
    return score, label, problems, tips


# --------------------------------------------------------- suggestions ---- #

def random_password(length=16):
    """Random password, har type ka kam se kam 1 character."""
    alphabet = string.ascii_letters + string.digits + SYMBOLS
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw) and any(c in SYMBOLS for c in pw)):
            return pw


def passphrase(words=4):
    """Yaad rakhne mein aasaan: Mango-Tiger-Lotus-Cloud-482!"""
    parts = [secrets.choice(WORDS).capitalize() for _ in range(words)]
    return "-".join(parts) + "-" + str(secrets.randbelow(900) + 100) + secrets.choice("!@#$%&*")


def suggest_alternatives():
    return [random_password(16), random_password(20), passphrase(4)]


# ----------------------------------------------------------------- main --- #

def main():
    print("=== Password Strength Analyzer ===")
    print("(Password type karte waqt screen pe nahi dikhega. Khali chhodo to exit.)\n")
    while True:
        pw = getpass.getpass("Password: ")
        if not pw:
            print("Bye!")
            break

        score, label, problems, tips = check_password(pw)
        filled = score * 30 // 100
        print(f"\nStrength : {label}  [{'#' * filled}{'-' * (30 - filled)}] {score}/100")
        print(f"Length   : {len(pw)}")

        if problems:
            print("\nProblems:")
            for p in problems:
                print(f"  - {p}")
        if tips:
            print("\nTips:")
            for t in tips:
                print(f"  - {t}")

        if score < 70:
            print("\nStronger alternatives (random, aapke password se related nahi):")
            for s in suggest_alternatives():
                print(f"  {s}")
        else:
            print("\nAchha password hai!")
        print()


if __name__ == "__main__":
    main()

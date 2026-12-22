def generate_builtin_reply(text: str, sender_name: str, bot_name: str) -> str:
    """More natural Banglish/English/Bangla replies that avoid repetition."""
    t = text.lower().strip()

    greetings = ["salam", "assalamu", "hello", "hey", "hi", "hola", "bonjour"]
    farewells = ["bye", "good night", "gn", "allah hafez", "tata", "mutlu"]
    bangla_greetings = ["সালাম", "হ্যালো", "হওয়ালে", "কেমন আছি"]
    bangla_farewells = ["আল্লাহ হাফেজ", "বিদা", "পleit", "দীর"]

    if any(w in t for w in greetings + bangla_greetings):
        return random.choice(
            [
                f"Walaikum Assalam {sender_name}! Shukriya! Apni kemon achen? 😊",
                f"Salam {sender_name}! Kemon cholche? Shukriya! ✨",
                f"Hey {sender_name}! Naam short how ache? Kemon achen?"
            ]
        )
    if any(w in t for w in farewells + bangla_farewells):
        return random.choice(
            [
                f"Allah Hafez {sender_name}! Bhalo thakben. 👋",
                f"Bye {sender_name!r}! Abar dekha hobe. ✨",
                f"Good night {sender_name!r}! Abar shomoy aise. 🌙",
            ]
        )
    if any(w in t for w in ("kemon", "how are you", "কেমন আছ", "তুমি কেমন", "কেমনি")):
        return random.choice(
            [
                f"Alhamdulillah bhalo achi! Apni kemon achen?",
                "Ei toh bhalo! Apnar din ta kemon jacche?",
                "Darun achi 😊 Ki korchen ekhon?",
            ]
        )
    if any(w in t for w in ("rangpur", "রংপুর", "carmichael", "begum rokeya", "modern")):
        return random.choice(
            [
                f"Rangpur mane shundor shohorti! Ki korchen ekhon {sender_name}?",
                f"Carmichael College ba Tajhat er kotha mone pore gelo! Apni khub poren?",
                f"Apni Rangpur er kon elakay? Banglar kotha korte chahiyele? 😊",
            ]
        )
    if any(w in t for w in ("joke", "মজা", "হাস্য", "ফুলপ্রসাদ", "জোক")):
        return random.choice(
            [
                f"Ekta choto joke: Apni ki phone diye ghor tolam? Ki phone amar moto girle nite parlam! 😂",
                f"Student er choti kahini: Exam theke niche niye gelam, teacher bollo 'Ki korci?' Main boli 'Exam topkorci!' 😄",
                f"WiFi theke der ace, tokhon ami bolchi 'Network down na!' 😅",
            ]
        )
    if any(w in t for w in ("name", "tomar nam", "tumi kemon", "কেমন তুমি", "তুমি কে", "tomar name", "tomar nam ki")):
        return random.choice(
            [
                f"Ami {bot_name} — ei chat er automated assistant bot! Kono question thakle bolte paren. 🤖",
                f"Apni {bot_name} — ei system er moddhe niye aschi! Keno genuine korte pari? 🧠",
                f"Ami ekta AI — nam nai, korte pari, apni khub somad holo! 🤖✨",
            ]
        )
    if any(w in t for w in ("weather", "brishti", "gorom", "sheet", "বৃষ্টি", "শীত", "গরম")):
        return random.choice(
            [
                f"Amader kache live weather data nai ekhon, tobe Rangpur er hawa ta shob somoy bhaloi lage! Apnar dike kemon?",
                f"Barish theke dukhi hoylam! Apni din ta kemon? 🌧️",
                f"Gorom din-theke der shei thaklam! Apni kemon achen?",
            ]
        )
    if any(w in t for w in ("time", "koyta", "কয়টা", "ঘোরা", "বেলে")):
        now = time.strftime("%I:%M %p")
        return random.choice(
            [
                f"Ekhon {now}! Time set korte chahiten to apni motive? 🕰️",
                f"Ami ekhon {now}! Apni somoy korte chay? 🌞",
                f"Time onujayi {now}! Ki korchen? 🕛",
            ]
        )
    if any(w in t for w in ("help", "helpdesk", "support", "sun", "সুন", "কি করব", "কি Korte hoy")):
        return random.choice(
            [
                f"Simple rules: polite thakben, slang/gala-gali korle auto IP ban hobe, ar kono personal number share korben na. Happy chatting! 😊",
                f"Ami ki help korte pari? Kono rule poreci na, kono command dite parini! Shobai smooth korbe! ✨",
                f"Q-cool: Rules: 1) Be respectful 2) No abuse/slang 3) No personal info 4) 5-min auto-clean. Done! 👍",
            ]
        )
    if any(w in t for w in ("bye", "good night", "gn", "allah hafez", "tata", "mutlu", "বিদা")):
        return random.choice(
            [
                f"Allah Hafez {sender_name}! Bhalo thakben. 👋",
                f"Good night {sender_name}! Abar dekha hobe. ✨",
                f"Bye {sender_name!r}! Abar shomoy aise. 🌙",
            ]
        )
    if "?" in t or any(
        w in t
        for w in ("ki ", "keno", "kivabe", "kothay", "kokhon", "what", "why", "how", "who", "can you", "tell me", "bolto", "bolo", "কি", "keno", "kivabe")
    ):
        return random.choice(
            [
                f"Bhalo proshno {sender_name}! Aro detail e bolle sundor kore answer dite parben. 😊",
                "Hmm, besh interesting topic! Onneder motamot o sunte bhalo lagbe.",
                f"Interesting! {sender_name} er opinion ki? 🤔",
            ]
        )
    # Fallback with slight variation
    return random.choice(
        [
            f"Ekhane adda ta jome uthche! 😊",
            f"Darun kotha bolchen! Tarpor ki holo?",
            f"Interesting! Onnoder motamot o sunte bhalo lagbe.",
            f"Sundor! Apni korte chay? Keno na? 😃",
        ]
    )
"""Periodic table: atomic number -> (symbol, english name, german name).

Used by the consistency check. Hostnames in a network may use the english or the
german name (or variants of it), so both are known here.
"""

ELEMENTS: dict[int, tuple[str, str, str]] = {
    1: ("H", "hydrogen", "wasserstoff"), 2: ("He", "helium", "helium"),
    3: ("Li", "lithium", "lithium"), 4: ("Be", "beryllium", "beryllium"),
    5: ("B", "boron", "bor"), 6: ("C", "carbon", "kohlenstoff"),
    7: ("N", "nitrogen", "stickstoff"), 8: ("O", "oxygen", "sauerstoff"),
    9: ("F", "fluorine", "fluor"), 10: ("Ne", "neon", "neon"),
    11: ("Na", "sodium", "natrium"), 12: ("Mg", "magnesium", "magnesium"),
    13: ("Al", "aluminium", "aluminium"), 14: ("Si", "silicon", "silicium"),
    15: ("P", "phosphorus", "phosphor"), 16: ("S", "sulfur", "schwefel"),
    17: ("Cl", "chlorine", "chlor"), 18: ("Ar", "argon", "argon"),
    19: ("K", "potassium", "kalium"), 20: ("Ca", "calcium", "calcium"),
    21: ("Sc", "scandium", "scandium"), 22: ("Ti", "titanium", "titan"),
    23: ("V", "vanadium", "vanadium"), 24: ("Cr", "chromium", "chrom"),
    25: ("Mn", "manganese", "mangan"), 26: ("Fe", "iron", "eisen"),
    27: ("Co", "cobalt", "cobalt"), 28: ("Ni", "nickel", "nickel"),
    29: ("Cu", "copper", "kupfer"), 30: ("Zn", "zinc", "zink"),
    31: ("Ga", "gallium", "gallium"), 32: ("Ge", "germanium", "germanium"),
    33: ("As", "arsenic", "arsen"), 34: ("Se", "selenium", "selen"),
    35: ("Br", "bromine", "brom"), 36: ("Kr", "krypton", "krypton"),
    37: ("Rb", "rubidium", "rubidium"), 38: ("Sr", "strontium", "strontium"),
    39: ("Y", "yttrium", "yttrium"), 40: ("Zr", "zirconium", "zirconium"),
    41: ("Nb", "niobium", "niob"), 42: ("Mo", "molybdenum", "molybdaen"),
    43: ("Tc", "technetium", "technetium"), 44: ("Ru", "ruthenium", "ruthenium"),
    45: ("Rh", "rhodium", "rhodium"), 46: ("Pd", "palladium", "palladium"),
    47: ("Ag", "silver", "silber"), 48: ("Cd", "cadmium", "cadmium"),
    49: ("In", "indium", "indium"), 50: ("Sn", "tin", "zinn"),
    51: ("Sb", "antimony", "antimon"), 52: ("Te", "tellurium", "tellur"),
    53: ("I", "iodine", "iod"), 54: ("Xe", "xenon", "xenon"),
    55: ("Cs", "caesium", "caesium"), 56: ("Ba", "barium", "barium"),
    57: ("La", "lanthanum", "lanthan"), 58: ("Ce", "cerium", "cer"),
    59: ("Pr", "praseodymium", "praseodym"), 60: ("Nd", "neodymium", "neodym"),
    61: ("Pm", "promethium", "promethium"), 62: ("Sm", "samarium", "samarium"),
    63: ("Eu", "europium", "europium"), 64: ("Gd", "gadolinium", "gadolinium"),
    65: ("Tb", "terbium", "terbium"), 66: ("Dy", "dysprosium", "dysprosium"),
    67: ("Ho", "holmium", "holmium"), 68: ("Er", "erbium", "erbium"),
    69: ("Tm", "thulium", "thulium"), 70: ("Yb", "ytterbium", "ytterbium"),
    71: ("Lu", "lutetium", "lutetium"), 72: ("Hf", "hafnium", "hafnium"),
    73: ("Ta", "tantalum", "tantal"), 74: ("W", "tungsten", "wolfram"),
    75: ("Re", "rhenium", "rhenium"), 76: ("Os", "osmium", "osmium"),
    77: ("Ir", "iridium", "iridium"), 78: ("Pt", "platinum", "platin"),
    79: ("Au", "gold", "gold"), 80: ("Hg", "mercury", "quecksilber"),
    81: ("Tl", "thallium", "thallium"), 82: ("Pb", "lead", "blei"),
    83: ("Bi", "bismuth", "bismut"), 84: ("Po", "polonium", "polonium"),
    85: ("At", "astatine", "astat"), 86: ("Rn", "radon", "radon"),
    87: ("Fr", "francium", "francium"), 88: ("Ra", "radium", "radium"),
    89: ("Ac", "actinium", "actinium"), 90: ("Th", "thorium", "thorium"),
    91: ("Pa", "protactinium", "protactinium"), 92: ("U", "uranium", "uran"),
    93: ("Np", "neptunium", "neptunium"), 94: ("Pu", "plutonium", "plutonium"),
    95: ("Am", "americium", "americium"), 96: ("Cm", "curium", "curium"),
    97: ("Bk", "berkelium", "berkelium"), 98: ("Cf", "californium", "californium"),
    99: ("Es", "einsteinium", "einsteinium"), 100: ("Fm", "fermium", "fermium"),
    101: ("Md", "mendelevium", "mendelevium"), 102: ("No", "nobelium", "nobelium"),
    103: ("Lr", "lawrencium", "lawrencium"), 104: ("Rf", "rutherfordium", "rutherfordium"),
    105: ("Db", "dubnium", "dubnium"), 106: ("Sg", "seaborgium", "seaborgium"),
    107: ("Bh", "bohrium", "bohrium"), 108: ("Hs", "hassium", "hassium"),
    109: ("Mt", "meitnerium", "meitnerium"), 110: ("Ds", "darmstadtium", "darmstadtium"),
    111: ("Rg", "roentgenium", "roentgenium"), 112: ("Cn", "copernicium", "copernicium"),
    113: ("Nh", "nihonium", "nihonium"), 114: ("Fl", "flerovium", "flerovium"),
    115: ("Mc", "moscovium", "moscovium"), 116: ("Lv", "livermorium", "livermorium"),
    117: ("Ts", "tennessine", "tenness"), 118: ("Og", "oganesson", "oganesson"),
}

# Common alternative spellings that should also count as the element's name.
ALIASES: dict[str, int] = {
    "kohlenstoff": 6, "silizium": 14, "jod": 53, "zaesium": 55, "cesium": 55,
    "kobalt": 27, "molybdaen": 42, "molybdan": 42,
    "wismut": 83, "tennessin": 117, "protaktinium": 91,
}


def element_names() -> dict[str, int]:
    """Lower-case element name (english, german, aliases) -> atomic number."""
    names: dict[str, int] = dict(ALIASES)
    for number, (_symbol, english, german) in ELEMENTS.items():
        names[english] = number
        names[german] = number
    return names


def symbol_map() -> dict[str, int]:
    """Lower-case symbol -> atomic number."""
    return {symbol.lower(): number for number, (symbol, _e, _g) in ELEMENTS.items()}

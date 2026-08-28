import sys

def run(program: str):
    total = 0
    output = []
    
    for line in program.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        
        if line == "OUT":
            output.append(chr(total))
        elif line.startswith("ADD "):
            x = int(line.split()[1])
            total = (total + x) & 0xFF
        elif line.startswith("XOR "):
            x = int(line.split()[1])
            total = total ^ x
        else:
            print(f"[!] Unknown instruction: {line}")
    
    return "".join(output)

program = sys.stdin.read()
print(run(program))

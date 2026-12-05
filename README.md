# MQTT jutiklių tinklo saugumo laboratorija (kursinio darbo praktinė dalis)

Komponentai: `mqttlab.py` (brokeris, klientas, Tap, PKI), `common.py` (konfigūracijos C0-C3),
`run_security.py` (T1-T9), `run_perf.py`, `run_misc.py` (žurnalas, konfigūracijos keitimas),
`run_endurance.py`, `make_figs.py`, `make_arch.py`.

## Paleidimas
    pip install -r requirements.txt
    python3 run_security.py      # -> results/security.json (rezultatų failai security_run2/3.json gauti pakartotinai paleidus)
    python3 run_perf.py          # -> results/perf.json  (~1 min)
    python3 run_misc.py          # -> results/misc.json
    python3 run_endurance.py 240 # -> results/endurance.json (240 s)
    python3 make_figs.py && python3 make_arch.py

Tik loopback (127.0.0.1), tik savo kontroliuojama aplinka. Sertifikatai ir slaptažodžiai - laboratoriniai.
Nuoroda į saugyklą: [https://github.com/acmejlol/mqtt-saugumo-laboratorija]

Licencija: MIT (failas LICENSE).

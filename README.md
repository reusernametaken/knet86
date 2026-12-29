# kNET's hourly battery readings

`readings.csv` is drawn at https://knet.2203.fyi/#battery. A scheduled job
(`.github/workflows/battery-log.yml` on `main`) adds to it once an hour.
Readings taken by hand go in `battery.csv` on `main` instead.

Times are Kremmling time. `board_f` is the radio's own temperature and
`outside_f` is the weather station at Kremmling's airport, both in Fahrenheit.

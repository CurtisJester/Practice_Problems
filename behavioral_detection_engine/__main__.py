from behavioral_detection_engine.engine.engine_driver import RiskEngine
from time import sleep

def main():
    r_engine = RiskEngine(mins_per_sec=5)
    r_engine.start()
    return


if __name__ == "__main__":
    main()
    exit(0)

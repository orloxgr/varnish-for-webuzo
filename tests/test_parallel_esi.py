"""Run the shipped optional-module qualification scenarios."""
import sys
from pathlib import Path
sys.path[:0] = [str(Path(__file__).resolve().parents[1]/"src"),str(Path(__file__).resolve().parents[1]/"shared")]
from parallel_esi_qualification import *

from setuptools import setup, find_packages

setup(
    name="logwatcher",
    version="1.0.0",
    description="Windows Event Log anomaly detector — brute-force, lockout, and privilege-escalation alerting",
    author="Suriya Boonsanong",
    packages=find_packages(exclude=["tests*"]),
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "logwatcher=logwatcher.cli:main",
        ],
    },
)

from setuptools import setup, find_packages

setup(
    name="etp-sdk",
    version="1.0.0",
    description="Plug-and-play tamper-evident security middleware for enterprise relational databases",
    packages=find_packages(),
    install_requires=[
        "cryptography>=42.0.0",
        "requests>=2.31.0",
    ],
    python_requires=">=3.9",
)


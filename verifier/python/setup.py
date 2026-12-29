"""Exclude the ACP #343 conformance runner from built distributions.

The runner stays in the source tree so repository tests and CI can import
`prokura_verify.acp343_conformance`. sdists and wheels omit that module.
"""
from setuptools import setup
from setuptools.command.build_py import build_py as _build_py


class build_py(_build_py):
    def find_package_modules(self, package, package_dir):
        modules = super().find_package_modules(package, package_dir)
        return [item for item in modules if item[1] != "acp343_conformance"]


setup(cmdclass={"build_py": build_py})

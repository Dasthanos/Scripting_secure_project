import zipfile


def install_plugin(archive_path, target):
    zipfile.ZipFile(archive_path).extractall(target)

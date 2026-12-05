import os


def backup(directory):
    archive = directory.rstrip("/") + ".tar.gz"
    cmd = "tar czf %s %s" % (archive, directory)
    os.system(cmd)
    return archive

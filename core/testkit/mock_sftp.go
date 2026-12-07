package testkit

import (
	"io"
	"os"
	"path"
	"path/filepath"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func (s *MockSSHServer) serveSFTP(ch ssh.Channel) {
	fs := jailFS{root: s.Root}
	srv := sftp.NewRequestServer(ch, sftp.Handlers{FileGet: fs, FilePut: fs, FileCmd: fs, FileList: fs})
	_ = srv.Serve()
	_ = srv.Close()
}

// jailFS maps SFTP absolute paths onto a directory on disk.
type jailFS struct{ root string }

func (j jailFS) real(p string) string {
	return filepath.Join(j.root, filepath.FromSlash(path.Clean("/"+p)))
}

func (j jailFS) Fileread(r *sftp.Request) (io.ReaderAt, error) { return os.Open(j.real(r.Filepath)) }

func (j jailFS) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	flags := r.Pflags()
	mode := os.O_WRONLY
	if flags.Creat {
		mode |= os.O_CREATE
	}
	if flags.Trunc {
		mode |= os.O_TRUNC
	}
	if flags.Excl {
		mode |= os.O_EXCL
	}
	return os.OpenFile(j.real(r.Filepath), mode, 0o644)
}

func (j jailFS) Filecmd(r *sftp.Request) error {
	p := j.real(r.Filepath)
	switch r.Method {
	case "Setstat":
		if r.AttrFlags().Permissions {
			return os.Chmod(p, r.Attributes().FileMode())
		}
		return nil
	case "Rename", "PosixRename":
		return os.Rename(p, j.real(r.Target))
	case "Rmdir":
		return os.Remove(p)
	case "Remove":
		return os.Remove(p)
	case "Mkdir":
		return os.Mkdir(p, 0o755)
	case "Symlink":
		return os.Symlink(j.real(r.Target), p)
	}
	return sftp.ErrSSHFxOpUnsupported
}

type listerAt []os.FileInfo

func (l listerAt) ListAt(f []os.FileInfo, off int64) (int, error) {
	if off >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(f, l[off:])
	if n < len(f) {
		return n, io.EOF
	}
	return n, nil
}

func (j jailFS) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	p := j.real(r.Filepath)
	switch r.Method {
	case "List":
		ents, err := os.ReadDir(p)
		if err != nil {
			return nil, err
		}
		out := make(listerAt, 0, len(ents))
		for _, e := range ents {
			if fi, err := e.Info(); err == nil {
				out = append(out, fi)
			}
		}
		return out, nil
	case "Stat":
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		return listerAt{fi}, nil
	case "Lstat":
		fi, err := os.Lstat(p)
		if err != nil {
			return nil, err
		}
		return listerAt{fi}, nil
	}
	return nil, sftp.ErrSSHFxOpUnsupported
}

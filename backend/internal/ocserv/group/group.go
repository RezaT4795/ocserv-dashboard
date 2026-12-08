package group

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/models"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/ocserv/configfile"
	logger "github.com/mmtaee/ocserv-dashboard/backend/internal/platform/logging"
)

type OcservGroup struct{}

type OcservGroupInterface interface {
	Create(name string, config *models.OcservGroupConfig) error
	Delete(name string) error
	DefaultsGroup() (*models.OcservGroupConfig, error)
	UpdateDefaultsGroup(config *models.OcservGroupConfig) error
	GroupList(ctx context.Context) ([]UnsyncedGroup, error)
}

func NewOcservGroup() *OcservGroup {
	return &OcservGroup{}
}

// Create creates a new group configuration file for the given group name.
// The file is written to ocserv.ConfigGroupBaseDir/<name> with permission 0640.
// It serializes the provided OcservGroupConfig into the file using pkg.ConfigWriter.
func (g *OcservGroup) Create(name string, config *models.OcservGroupConfig) error {
	filename := filepath.Join(configfile.ConfigGroupBaseDir, name)

	// Open file with create, truncate, write-only flags and permission 0640
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0640)
	if err != nil {
		return err
	}
	defer file.Close()

	err = configfile.ConfigWriter(file, configfile.ToMap(config))
	if err != nil {
		return err
	}
	return nil
}

// Delete resets group assignments and removes inherited configuration files.
func (g *OcservGroup) Delete(name string) error {
	return DeleteGroupFiles(
		configfile.OcpasswdPath,
		configfile.ConfigGroupBaseDir,
		configfile.ConfigUserBaseDir,
		name,
	)
}

// DefaultsGroup loads and returns the default group configuration
// from ocserv.DefaultGroupFile. The configuration is parsed into
// OcservGroupConfig via an intermediate map and JSON conversion.
func (g *OcservGroup) DefaultsGroup() (*models.OcservGroupConfig, error) {
	configInterface, err := configfile.ParseOcservConfigFile(configfile.DefaultGroupFile)
	if err != nil {
		return nil, err
	}

	config, err := configfile.GroupConfigToModel(configInterface)
	if err != nil {
		return nil, err
	}
	return &config, nil
}

// UpdateDefaultsGroup overwrites the ocserv.DefaultGroupFile with
// the provided OcservGroupConfig. The file is opened with create,
// truncate, and write-only flags and written with permission 0640.
func (g *OcservGroup) UpdateDefaultsGroup(config *models.OcservGroupConfig) error {
	file, err := os.OpenFile(configfile.DefaultGroupFile, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0640)
	if err != nil {
		return err
	}
	defer file.Close()

	err = configfile.ConfigWriter(file, configfile.ToMap(config))
	if err != nil {
		return err
	}
	return nil
}

// GroupList scans the ConfigGroupBaseDir for directories and returns their configurations.
// It respects context cancellation.
func (g *OcservGroup) GroupList(ctx context.Context) ([]UnsyncedGroup, error) {
	var groups []UnsyncedGroup

	err := filepath.WalkDir(configfile.ConfigGroupBaseDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			logger.Error("Failed to access path %s error %v", path, err)
			return nil
		}

		if ctx.Err() != nil {
			return ctx.Err()
		}

		if d.IsDir() {
			return nil
		}

		group := UnsyncedGroup{
			Name: d.Name(),
			Path: path,
		}

		conf, err := configfile.ParseOcservConfigFile(path)
		if err != nil {
			return nil
		}

		config, err := configfile.GroupConfigToModel(conf)
		if err != nil {
			return nil
		}

		group.Config = &config
		groups = append(groups, group)
		return nil
	})

	if err != nil {
		return nil, err
	}

	return groups, nil
}

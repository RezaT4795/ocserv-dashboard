package units

import (
	"context"
	"errors"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/platform/database"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestGroupDeleteRepositoryAtomicMembershipUpdate(t *testing.T) {
	failure := errors.New("user membership update failed")

	tests := []struct {
		name      string
		deleted   int64
		updateErr error
		wantErr   error
	}{
		{
			name:    "success",
			deleted: 1,
		},
		{
			name:      "membership update failure",
			deleted:   1,
			updateErr: failure,
			wantErr:   failure,
		},
		{
			name:    "missing group",
			deleted: 0,
			wantErr: gorm.ErrRecordNotFound,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sqlDB, mock, err := sqlmock.New()
			require.NoError(t, err)
			defer sqlDB.Close()

			db, err := gorm.Open(
				postgres.New(postgres.Config{Conn: sqlDB}),
				&gorm.Config{
					DisableAutomaticPing: true,
				},
			)

			require.NoError(t, err)

			originalDB := database.PostgresDB
			database.PostgresDB = db

			t.Cleanup(func() {
				database.PostgresDB = originalDB
			})

			mock.ExpectBegin()

			mock.ExpectExec(`DELETE FROM "ocserv_groups" WHERE id = \$1 AND name = \$2`).
				WithArgs("7", "premium").
				WillReturnResult(sqlmock.NewResult(0, tc.deleted))

			if tc.deleted == 1 {
				update := mock.ExpectExec(`UPDATE "ocserv_users" SET "group"=\$1,"updated_at"=\$2 WHERE "group" = \$3`).
					WithArgs("defaults", sqlmock.AnyArg(), "premium")

				if tc.updateErr != nil {
					update.WillReturnError(tc.updateErr)
				} else {
					update.WillReturnResult(sqlmock.NewResult(0, 3))
				}
			}

			if tc.wantErr != nil {
				mock.ExpectRollback()
			} else {
				mock.ExpectCommit()
			}

			err = repository.NewOcservGroupRepository().
				DeleteAndResetUsers(
					context.Background(),
					"7",
					"premium",
				)

			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
			}

			require.NoError(t, mock.ExpectationsWereMet())
		})
	}
}

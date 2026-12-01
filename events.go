package proton_api_bridge

import (
	"context"

	"github.com/rclone/go-proton-api"
)

// GetLatestVolumeEventID returns the ID of the newest event of the volume
// that holds the main share. GetVolumeEvents returns the events after it.
func (protonDrive *ProtonDrive) GetLatestVolumeEventID(ctx context.Context) (string, error) {
	return protonDrive.c.GetLatestVolumeEventID(ctx, protonDrive.MainShare.VolumeID)
}

// GetVolumeEvents returns the events of the main share's volume after
// eventID. The returned EventID is the one to pass on the next call. When
// Refresh is set, events were lost and the caller should forget everything it
// knows about the volume.
//
// Cached links the events mention are dropped, so later lookups fetch them
// again; Refresh clears the whole cache.
func (protonDrive *ProtonDrive) GetVolumeEvents(ctx context.Context, eventID string) (proton.DriveEvent, error) {
	event, err := protonDrive.c.GetVolumeEvent(ctx, protonDrive.MainShare.VolumeID, eventID)
	if err != nil {
		return proton.DriveEvent{}, err
	}
	if event.Refresh {
		protonDrive.ClearCache()
		return event, nil
	}
	for _, linkEvent := range event.Events {
		// A deleted folder takes its children with it; other changes
		// leave the children's links and keys valid.
		protonDrive.removeLinkIDFromCache(linkEvent.Link.LinkID, linkEvent.EventType == proton.LinkEventDelete)
	}
	return event, nil
}

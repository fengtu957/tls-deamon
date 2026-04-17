package runner

import (
	"sync"
	"time"
)

type Snapshot struct {
	StartedAt         time.Time
	RunInProgress     bool
	LastRunStartedAt  time.Time
	LastRunFinishedAt time.Time
	LastRunError      string
	NextRunAt         time.Time
	Jobs              map[string]JobSnapshot
}

type JobSnapshot struct {
	Status            string
	Message           string
	LastError         string
	LastRunStartedAt  time.Time
	LastRunFinishedAt time.Time
}

type statusStore struct {
	mu                sync.RWMutex
	startedAt         time.Time
	runInProgress     bool
	lastRunStartedAt  time.Time
	lastRunFinishedAt time.Time
	lastRunError      string
	nextRunAt         time.Time
	jobs              map[string]JobSnapshot
}

func newStatusStore(jobNames []string) *statusStore {
	jobs := make(map[string]JobSnapshot, len(jobNames))
	for _, name := range jobNames {
		jobs[name] = JobSnapshot{
			Status:  "pending",
			Message: "等待首次巡检。",
		}
	}

	return &statusStore{
		startedAt: time.Now().UTC(),
		jobs:      jobs,
	}
}

func (s *statusStore) beginRun() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	s.runInProgress = true
	s.lastRunStartedAt = now
	s.lastRunError = ""
	return now
}

func (s *statusStore) finishRun(runErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.runInProgress = false
	s.lastRunFinishedAt = time.Now().UTC()
	if runErr != nil {
		s.lastRunError = runErr.Error()
	} else {
		s.lastRunError = ""
	}
}

func (s *statusStore) setNextRun(next time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextRunAt = next.UTC()
}

func (s *statusStore) clearNextRun() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextRunAt = time.Time{}
}

func (s *statusStore) beginJob(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	job := s.jobs[name]
	job.Status = "running"
	job.Message = "正在校验证书、写入 DNS challenge，并同步七牛配置。"
	job.LastError = ""
	job.LastRunStartedAt = time.Now().UTC()
	s.jobs[name] = job
}

func (s *statusStore) finishJob(name, status, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	job := s.jobs[name]
	job.Status = status
	job.Message = message
	job.LastError = ""
	job.LastRunFinishedAt = time.Now().UTC()
	s.jobs[name] = job
}

func (s *statusStore) failJob(name string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	job := s.jobs[name]
	job.Status = "failed"
	job.Message = "最近一次巡检失败。"
	job.LastError = err.Error()
	job.LastRunFinishedAt = time.Now().UTC()
	s.jobs[name] = job
}

func (s *statusStore) snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	jobs := make(map[string]JobSnapshot, len(s.jobs))
	for name, job := range s.jobs {
		jobs[name] = job
	}

	return Snapshot{
		StartedAt:         s.startedAt,
		RunInProgress:     s.runInProgress,
		LastRunStartedAt:  s.lastRunStartedAt,
		LastRunFinishedAt: s.lastRunFinishedAt,
		LastRunError:      s.lastRunError,
		NextRunAt:         s.nextRunAt,
		Jobs:              jobs,
	}
}

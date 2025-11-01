package Crypt::Gost28147::BlockCipher;
use strict;
use warnings;
use Crypt::Gost28147::SBoxes qw/get/;

sub _rotl {
  my ($x, $n) = @_;
  return (($x << $n) & 0xFFFFFFFF) | (($x & 0xFFFFFFFF) >> (32 - $n));
}

sub _f {
  my ($data, $subkey, $sbox) = @_;
  my $sum = ($data + $subkey) & 0xFFFFFFFF;
  my $out = 0;
  for my $i (0..7) {                              # i=0 => low nibble uses pi0
    my $n = ($sum >> ($i*4)) & 0xF;
    $out |= ($sbox->[$i][$n] & 0xF) << ($i*4);
  }
  return _rotl($out, 11);
}

sub make_key_schedule {
  my ($class, $key) = @_;
  die 'key must be 32 bytes' unless defined $key && length($key) == 32;
  my @ks; for my $i (0..7) { $ks[$i] = unpack('N', substr($key,$i*4,4)); }
  return \@ks;
}

sub encrypt_block {
  my ($class, $left, $right, $ks, $sbox_name) = @_;
  my $sbox = get($sbox_name);
  my @idx = (0..7, 0..7, 0..7, reverse 0..7); # K1..K24 up, K25..K32 down
  my ($a1,$a0) = ($left, $right);
  for my $i (0..30) {                           # rounds 1..31: G
    my $tmp = $a0;
    $a0 = ($a1 ^ _f($a0, $ks->[$idx[$i]], $sbox)) & 0xFFFFFFFF;
    $a1 = $tmp;
  }
  my $y1 = ($a1 ^ _f($a0, $ks->[$idx[31]], $sbox)) & 0xFFFFFFFF; # G*
  my $y0 = $a0;
  return ($y1, $y0);
}

sub decrypt_block {
  my ($class, $left, $right, $ks, $sbox_name) = @_;
  my $sbox = get($sbox_name);
  my @idx = reverse( (0..7, 0..7, 0..7, reverse 0..7) );
  my ($a1,$a0) = ($left, $right);
  for my $i (0..30) {
    my $tmp = $a0;
    $a0 = ($a1 ^ _f($a0, $ks->[$idx[$i]], $sbox)) & 0xFFFFFFFF;
    $a1 = $tmp;
  }
  my $y1 = ($a1 ^ _f($a0, $ks->[$idx[31]], $sbox)) & 0xFFFFFFFF;
  my $y0 = $a0;
  return ($y1, $y0);
}

1;


